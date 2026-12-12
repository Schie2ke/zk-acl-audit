// Offline benchmarking on local Circom BN254 fixtures. Uses gnark-crypto FFT/MSM.
// Read snarkjs query points in Montgomery form; evaluate all A,B,C rows directly.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc"
	bn "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"io"
	"math/big"
	"os"
	"runtime"
	"time"
)

type F = fr.Element
type G = bn.G1Affine
type H = bn.G2Affine

var le = binary.LittleEndian

func ok(e error) {
	if e != nil {
		panic(e)
	}
}
func must(t bool) {
	if !t {
		panic("format or witness")
	}
}
func read(r io.Reader, b []byte) { _, e := io.ReadFull(r, b); ok(e) }
func section(file, magic string, id int) (*os.File, int) {
	f, e := os.Open(file)
	ok(e)
	b := make([]byte, 12)
	read(f, b)
	must(string(b[:4]) == magic)
	n := int(le.Uint32(b[8:]))
	for j := 0; j < n; j++ {
		read(f, b)
		size := int(le.Uint64(b[4:]))
		if int(le.Uint32(b)) == id {
			return f, size
		}
		_, e := f.Seek(int64(size), 1)
		ok(e)
	}
	panic("no section")
}
func block(file, magic string, id int) []byte {
	f, n := section(file, magic, id)
	defer f.Close()
	b := make([]byte, n)
	read(f, b)
	return b
}
func scalar(b []byte) F { z, e := fr.LittleEndian.Element((*[32]byte)(b)); ok(e); return z }
func num(b []byte) int  { return int(le.Uint32(b)) }
func raw(b []byte) fp.Element {
	return fp.Element{le.Uint64(b), le.Uint64(b[8:]), le.Uint64(b[16:]), le.Uint64(b[24:])}
}
func p1(b []byte) (x G) { x.X = raw(b); x.Y = raw(b[32:]); return }
func p2(b []byte) (x H) {
	x.X.A0 = raw(b)
	x.X.A1 = raw(b[32:])
	x.Y.A0 = raw(b[64:])
	x.Y.A1 = raw(b[96:])
	return
}
func str1(p G) []string { return []string{p.X.String(), p.Y.String(), "1"} }
func str2(q H) [][]string {
	return [][]string{{q.X.A0.String(), q.X.A1.String()}, {q.Y.A0.String(), q.Y.A1.String()}, {"1", "0"}}
}
func getPoints[T any](file string, id, n, w int, fn func([]byte) T) []T {
	f, m := section(file, "zkey", id)
	defer f.Close()
	must(m == n*w)
	a := make([]T, n)
	b := make([]byte, w*8192)
	for i := 0; i < n; i += 8192 {
		l := min(n-i, 8192)
		read(f, b[:l*w])
		for j := 0; j < l; j++ {
			a[i+j] = fn(b[j*w:])
		}
	}
	return a
}

type PK struct {
	n, p, m, d  int
	a, b, d1    G
	b2, d2      H
	u, v, l, h  []G
	q           []H
	offset, idx []uint32
	coeff       []F
	dom         *fft.Domain
	z, x, y, c  []F
}

func load(key, cs string) *PK {
	b := block(key, "zkey", 2)
	r := block(cs, "r1cs", 1)
	k := &PK{n: num(b[72:]), p: num(b[76:]), m: num(r[60:]), d: num(b[80:]), a: p1(b[84:]), b: p1(b[148:]), b2: p2(b[212:]), d1: p1(b[468:]), d2: p2(b[532:])}
	must(k.n == num(r[36:]) && k.p == num(r[40:])+num(r[44:]) && k.d >= k.m+k.p+1)
	k.u = getPoints(key, 5, k.n, 64, p1)
	k.v = getPoints(key, 6, k.n, 64, p1)
	k.q = getPoints(key, 7, k.n, 128, p2)
	k.l = getPoints(key, 8, k.n-k.p-1, 64, p1)
	k.h = getPoints(key, 9, k.d, 64, p1)
	f, size := section(cs, "r1cs", 2)
	defer f.Close()
	reader := bufio.NewReaderSize(f, 1<<20)
	terms := (size - 12*k.m) / 36
	k.offset = make([]uint32, 3*k.m+1)
	k.idx = make([]uint32, terms)
	k.coeff = make([]F, terms)
	var u [36]byte
	pos := 0
	for i := 0; i < 3*k.m; i++ {
		read(reader, u[:4])
		length := num(u[:])
		for j := 0; j < length; j++ {
			read(reader, u[:])
			k.idx[pos] = le.Uint32(u[:])
			k.coeff[pos] = scalar(u[4:])
			pos++
		}
		k.offset[i+1] = uint32(pos)
	}
	must(terms == pos)
	w, err := fr.Generator(uint64(2 * k.d))
	ok(err)
	k.dom = fft.NewDomain(uint64(k.d), fft.WithShift(w))
	k.z = make([]F, k.n)
	k.x = make([]F, k.d)
	k.y = make([]F, k.d)
	k.c = make([]F, k.d)
	return k
}
func (k *PK) eval(i int) (s F) {
	var b F
	for j := k.offset[i]; j < k.offset[i+1]; j++ {
		b.Mul(&k.z[k.idx[j]], &k.coeff[j])
		s.Add(&s, &b)
	}
	return
}
func par(n int, fn func(int, int)) {
	workers := runtime.GOMAXPROCS(0)
	done := make(chan bool, workers)
	for j := 0; j < workers; j++ {
		go func(j int) { fn(n*j/workers, n*(j+1)/workers); done <- true }(j)
	}
	for j := 0; j < workers; j++ {
		<-done
	}
}
func ms(t time.Time) float64 { return float64(time.Since(t)) / 1e6 }
func rng() *big.Int          { var x F; _, e := x.SetRandom(); ok(e); return x.BigInt(new(big.Int)) }
func (k *PK) prove(buf []byte) map[string]any {
	t := time.Now()
	must(len(buf) == k.n*32)
	par(k.n, func(lo, hi int) {
		for i := lo; i < hi; i++ {
			k.z[i] = scalar(buf[32*i:])
		}
	})
	must(k.z[0].IsOne())
	clear(k.x[k.m:])
	clear(k.y[k.m:])
	clear(k.c[k.m:])
	par(k.m, func(lo, hi int) {
		for i := lo; i < hi; i++ {
			k.x[i] = k.eval(3 * i)
			k.y[i] = k.eval(3*i + 1)
			k.c[i] = k.eval(3*i + 2)
			var z F
			z.Mul(&k.x[i], &k.y[i])
			if !z.Equal(&k.c[i]) {
				panic(fmt.Sprint("unsatisfied constraint ", i))
			}
		}
	})
	copy(k.x[k.m:], k.z[:k.p+1])
	checked := ms(t)
	threads := runtime.GOMAXPROCS(0)
	for _, a := range [][]F{k.x, k.y, k.c} {
		k.dom.FFTInverse(a, fft.DIF, fft.WithNbTasks(threads))
		k.dom.FFT(a, fft.DIT, fft.OnCoset(), fft.WithNbTasks(threads))
	}
	par(k.d, func(lo, hi int) {
		for i := lo; i < hi; i++ {
			k.x[i].Mul(&k.x[i], &k.y[i])
			k.x[i].Sub(&k.x[i], &k.c[i])
		}
	})
	fftend := ms(t)
	conf := ecc.MultiExpConfig{NbTasks: threads}
	var A, B, C, T G
	var Q, U H
	_, e := A.MultiExp(k.u, k.z, conf)
	ok(e)
	_, e = B.MultiExp(k.v, k.z, conf)
	ok(e)
	_, e = Q.MultiExp(k.q, k.z, conf)
	ok(e)
	_, e = C.MultiExp(k.l, k.z[k.p+1:], conf)
	ok(e)
	_, e = T.MultiExp(k.h, k.x, conf)
	ok(e)
	C.Add(&C, &T)
	r, s := rng(), rng()
	A.Add(&A, &k.a)
	T.ScalarMultiplication(&k.d1, r)
	A.Add(&A, &T)
	B.Add(&B, &k.b)
	T.ScalarMultiplication(&k.d1, s)
	B.Add(&B, &T)
	Q.Add(&Q, &k.b2)
	U.ScalarMultiplication(&k.d2, s)
	Q.Add(&Q, &U)
	T.ScalarMultiplication(&A, s)
	C.Add(&C, &T)
	T.ScalarMultiplication(&B, r)
	C.Add(&C, &T)
	rs := new(big.Int).Mul(r, s)
	rs.Mod(rs, fr.Modulus())
	T.ScalarMultiplication(&k.d1, rs)
	C.Sub(&C, &T)
	pub := []string{}
	for _, v := range k.z[1 : k.p+1] {
		pub = append(pub, v.String())
	}
	proof := map[string]any{"protocol": "groth16", "curve": "bn128", "pi_a": str1(A), "pi_b": str2(Q), "pi_c": str1(C)}
	return map[string]any{"proof": proof, "publicSignals": pub, "prove_ms": ms(t), "r1cs_ms": checked, "fft_ms": fftend - checked, "constraints": k.m}
}
func main() {
	t := time.Now()
	k := load(os.Args[1], os.Args[2])
	runtime.GC()
	out := json.NewEncoder(os.Stdout)
	ok(out.Encode(map[string]any{"ready": true, "load_ms": ms(t), "workers": runtime.GOMAXPROCS(0), "n": k.n, "p": k.p, "d": k.d}))
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		b := block(scanner.Text(), "wtns", 2)
		ok(out.Encode(k.prove(b)))
	}
	ok(scanner.Err())
}
