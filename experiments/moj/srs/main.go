// Offline benchmark-only Groth16 setup for Circom BN254 R1CS.
// Single-party fresh random scalars, never exported. Not a ceremony.
// The measured proving engine and verification engine remain snarkjs 0.7.5.
package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	bn "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"io"
	"math/big"
	"os"
	"runtime"
	"sync"
	"time"
)

type F = fr.Element

var le = binary.LittleEndian
var one = fr.One()
var g1tab [26][]bn.G1Affine
var g2tab [26][]bn.G2Affine

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func must(b bool) {
	if !b {
		panic("format or consistency check failed")
	}
}
func randF() (r F) {
	for r.IsZero() {
		_, err := r.SetRandom()
		check(err)
	}
	return
}
func tables() {
	a, b, _, _ := bn.Generators()
	for i := 0; i < 26; i++ {
		g1tab[i] = make([]bn.G1Affine, 1024)
		g2tab[i] = make([]bn.G2Affine, 1024)
		p, q := a, b
		for j := 1; j < 1024; j++ {
			g1tab[i][j].FromJacobian(&p)
			g2tab[i][j].FromJacobian(&q)
			p.AddAssign(&a)
			q.AddAssign(&b)
		}
		for j := 0; j < 10; j++ {
			a.DoubleAssign()
			b.DoubleAssign()
		}
	}
}
func digit(b *[4]uint64, i int) uint64 {
	n, k := i*10/64, i*10%64
	v := b[n] >> k
	if k > 54 && n < 3 {
		v |= b[n+1] << (64 - k)
	}
	return v & 1023
}
func mul1(x F) (a bn.G1Affine) {
	if x.IsZero() {
		return
	}
	b := x.Bits()
	var p bn.G1Jac
	first := true
	for i := 0; i < 26; i++ {
		j := digit(&b, i)
		if j != 0 {
			q := &g1tab[i][j]
			if first {
				p.FromAffine(q)
				first = false
			} else {
				p.AddMixed(q)
			}
		}
	}
	a.FromJacobian(&p)
	return
}
func mul2(x F) (a bn.G2Affine) {
	if x.IsZero() {
		return
	}
	b := x.Bits()
	var p bn.G2Jac
	first := true
	for i := 0; i < 26; i++ {
		j := digit(&b, i)
		if j != 0 {
			q := &g2tab[i][j]
			if first {
				p.FromAffine(q)
				first = false
			} else {
				p.AddMixed(q)
			}
		}
	}
	a.FromJacobian(&p)
	return
}
func put(b []byte, x [4]uint64) {
	for i := range x {
		le.PutUint64(b[i*8:], x[i])
	}
}
func point(b []byte, x F, two bool) {
	if two {
		v := mul2(x)
		put(b, v.X.A0)
		put(b[32:], v.X.A1)
		put(b[64:], v.Y.A0)
		put(b[96:], v.Y.A1)
	} else {
		u := mul1(x)
		put(b, u.X)
		put(b[32:], u.Y)
	}
}
func openSection(filename, kind string, id int) (*os.File, int64) {
	f, e := os.Open(filename)
	check(e)
	b := make([]byte, 12)
	_, e = io.ReadFull(f, b)
	check(e)
	must(string(b[:4]) == kind)
	n := int(le.Uint32(b[8:]))
	for i := 0; i < n; i++ {
		_, e = io.ReadFull(f, b)
		check(e)
		size := int64(le.Uint64(b[4:]))
		if int(le.Uint32(b)) == id {
			return f, size
		}
		_, e = f.Seek(size, 1)
		check(e)
	}
	panic("section not found")
}
func slice(filename, kind string, id int) []byte {
	f, n := openSection(filename, kind, id)
	defer f.Close()
	data := make([]byte, n)
	_, err := io.ReadFull(f, data)
	check(err)
	return data
}

var file *os.File
var w *bufio.Writer
var start = time.Now()

func write(b []byte)   { _, err := w.Write(b); check(err) }
func num(v int)        { var b [4]byte; le.PutUint32(b[:], uint32(v)); write(b[:]) }
func pos() int64       { check(w.Flush()); p, e := file.Seek(0, 1); check(e); return p }
func section(i, n int) { num(i); var b [8]byte; le.PutUint64(b[:], uint64(n)); write(b[:]) }
func scalar(v *big.Int) {
	var b [32]byte
	v.FillBytes(b[:])
	for i := 0; i < 16; i++ {
		b[i], b[31-i] = b[31-i], b[i]
	}
	write(b[:])
}
func points(id int, x []F, is2 bool) {
	size := 64
	if is2 {
		size = 128
	}
	if id > 0 {
		section(id, size*len(x))
	}
	for i := 0; i < len(x); i += 32768 {
		z := x[i:min(i+32768, len(x))]
		data := make([]byte, size*len(z))
		nt := min(len(z), runtime.GOMAXPROCS(0))
		var wg sync.WaitGroup
		for t := 0; t < nt; t++ {
			wg.Add(1)
			go func(t int) {
				defer wg.Done()
				for j := len(z) * t / nt; j < len(z)*(t+1)/nt; j++ {
					point(data[j*size:], z[j], is2)
				}
			}(t)
		}
		wg.Wait()
		write(data)
	}
	if id > 0 {
		fmt.Println("section", id, len(x), time.Since(start))
	}
}
func domain(t F, n int) ([]F, F) {
	// L_i(t)=(t^n-1) / (n*(t/omega^i-1)), omega=5^((r-1)/n)
	var g, a, den, scale F
	g.SetUint64(5)
	g.Exp(g, new(big.Int).Div(new(big.Int).Sub(fr.Modulus(), big.NewInt(1)), big.NewInt(int64(n))))
	g.Inverse(&g)
	a.Exp(t, big.NewInt(int64(n)))
	a.Sub(&a, &one)
	must(!a.IsZero())
	den.SetUint64(uint64(n))
	scale.Div(&a, &den)
	z := make([]F, n)
	for i := range z {
		z[i].Sub(&t, &one)
		t.Mul(&t, &g)
	}
	z = fr.BatchInvert(z)
	for i := range z {
		z[i].Mul(&z[i], &scale)
	}
	return z, g
}
func from(b []byte) F { f, e := fr.LittleEndian.Element((*[32]byte)(b)); check(e); return f }
func checkWitness(filename, wtns string, n, m int) {
	wb := slice(wtns, "wtns", 2)
	must(len(wb) == 32*n)
	v := make([]F, n)
	for i := range v {
		v[i] = from(wb[i*32:])
	}
	must(v[0].IsOne())
	f, _ := openSection(filename, "r1cs", 2)
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	var buf [36]byte
	for i := 0; i < m; i++ {
		var row [3]F
		for j := 0; j < 3; j++ {
			_, e := io.ReadFull(r, buf[:4])
			check(e)
			l := int(le.Uint32(buf[:]))
			for k := 0; k < l; k++ {
				_, e := io.ReadFull(r, buf[:])
				check(e)
				u := from(buf[4:])
				u.Mul(&u, &v[le.Uint32(buf[:])])
				row[j].Add(&row[j], &u)
			}
		}
		if !row[0].Mul(&row[0], &row[1]).Equal(&row[2]) {
			panic(fmt.Sprint("bad row ", i))
		}
	}
	fmt.Println("witness passed", m, "constraints")
}
func main() {
	must(len(os.Args) == 4)
	src := os.Args[2]
	h := slice(src, "r1cs", 1)
	must(le.Uint32(h) == 32)
	p := new(big.Int).SetBytes(reverse(h[4:36]))
	must(p.Cmp(fr.Modulus()) == 0)
	n := int(le.Uint32(h[36:]))
	np := int(le.Uint32(h[40:]) + le.Uint32(h[44:]))
	m := int(le.Uint32(h[60:]))
	if os.Args[1] == "check" {
		checkWitness(src, os.Args[3], n, m)
		return
	}
	must(os.Args[1] == "setup")
	d := 1
	for d < m+np+1 {
		d *= 2
	}
	fmt.Println("vars, public, rows, domain", n, np, m, d)
	tables()
	alpha, beta, gamma, delta, t := randF(), randF(), randF(), randF(), randF()
	var ig, id F
	ig.Inverse(&gamma)
	id.Inverse(&delta)
	for _, v := range []F{alpha, beta, gamma, delta, one, {}} {
		var test1 bn.G1Affine
		var test2 bn.G2Affine
		test1.ScalarMultiplicationBase(v.BigInt(new(big.Int)))
		test2.ScalarMultiplicationBase(v.BigInt(new(big.Int)))
		a, b := mul1(v), mul2(v)
		must(a.Equal(&test1) && b.Equal(&test2))
	}
	var err error
	file, err = os.Create(os.Args[3])
	check(err)
	defer file.Close()
	w = bufio.NewWriterSize(file, 1<<20)
	write([]byte("zkey"))
	num(1)
	num(9)
	section(1, 4)
	num(1)
	section(2, 4+32+4+32+12+3*64+3*128)
	num(32)
	scalar(fp.Modulus())
	num(32)
	scalar(fr.Modulus())
	num(n)
	num(np)
	num(d)
	points(0, []F{alpha, beta}, false)
	points(0, []F{beta, gamma}, true)
	points(0, []F{delta}, false)
	points(0, []F{delta}, true)
	offset := pos()
	section(4, 0)
	num(0)
	nc := 0
	var r2 F
	r2.SetBigInt(new(big.Int).Lsh(big.NewInt(1), 256))
	var tmp [44]byte
	add := func(mat, row, col int, v F) {
		le.PutUint32(tmp[0:], uint32(mat))
		le.PutUint32(tmp[4:], uint32(row))
		le.PutUint32(tmp[8:], uint32(col))
		v.Mul(&v, &r2)
		put(tmp[12:], v)
		write(tmp[:])
		nc++
	}
	L, _ := domain(t, d)
	A := make([]F, n)
	B := make([]F, n)
	C := make([]F, n)
	arr := [3][]F{A, B, C}
	f, _ := openSection(src, "r1cs", 2)
	r := bufio.NewReaderSize(f, 1<<20)
	var buf [36]byte
	for i := 0; i < m; i++ {
		for j := 0; j < 3; j++ {
			_, e := io.ReadFull(r, buf[:4])
			check(e)
			l := int(le.Uint32(buf[:]))
			for k := 0; k < l; k++ {
				_, e := io.ReadFull(r, buf[:])
				check(e)
				s := int(le.Uint32(buf[:]))
				v := from(buf[4:])
				if j < 2 {
					add(j, i, s, v)
				}
				v.Mul(&v, &L[i])
				arr[j][s].Add(&arr[j][s], &v)
			}
		}
	}
	f.Close()
	for i := 0; i <= np; i++ {
		add(0, m+i, i, one)
		A[i].Add(&A[i], &L[m+i])
	}
	end := pos()
	must(end-offset == 16+44*int64(nc))
	_, err = file.Seek(offset, 0)
	check(err)
	section(4, 4+44*nc)
	num(nc)
	check(w.Flush())
	_, err = file.Seek(end, 0)
	check(err)
	for i := 0; i < n; i++ {
		var a, b F
		a.Mul(&A[i], &beta)
		b.Mul(&B[i], &alpha)
		C[i].Add(&C[i], &a)
		C[i].Add(&C[i], &b)
		if i <= np {
			C[i].Mul(&C[i], &ig)
		} else {
			C[i].Mul(&C[i], &id)
		}
	}
	points(3, C[:np+1], false)
	points(5, A, false)
	points(6, B, false)
	points(7, B, true)
	points(8, C[np+1:], false)
	// On the odd coset the prover evaluates A*B-C. Even evaluations vanish.
	// H-query bases are odd Lagrange polynomials of the 2d domain divided by delta.
	var g, scale, den F
	g.SetUint64(5)
	g.Exp(g, new(big.Int).Div(new(big.Int).Sub(fr.Modulus(), big.NewInt(1)), big.NewInt(int64(2*d))))
	g.Inverse(&g)
	scale.Exp(t, big.NewInt(int64(2*d)))
	scale.Sub(&scale, &one)
	must(!scale.IsZero())
	den.SetUint64(uint64(2 * d))
	scale.Div(&scale, &den)
	scale.Mul(&scale, &id)
	t.Mul(&t, &g)
	g.Square(&g)
	for i := range L {
		L[i].Sub(&t, &one)
		t.Mul(&t, &g)
	}
	L = fr.BatchInvert(L)
	for i := range L {
		L[i].Mul(&L[i], &scale)
	}
	points(9, L, false)
	fmt.Println("OK", pos(), time.Since(start))
}
func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}
