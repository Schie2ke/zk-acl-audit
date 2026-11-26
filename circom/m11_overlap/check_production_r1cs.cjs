'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const HERE = path.dirname(__dirname);
const BUILD = process.env.ZKFW_BUILD_N128 || path.join(HERE, 'build_n128');
const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(HERE, '../node_modules');
const { CircomRunner, bindings } = require(path.join(DEPS, 'circom2'));
const snarkjs = require(path.join(DEPS, 'snarkjs'));
const NAME = 'fw_delta_light_strong_N128_Q2_k4';
function parseSymToMap(symPath) {
  // Returns { wireIdx -> signalName, nameToWire: Map<signalName, wireIdx>, maxWire }
  const text = fs.readFileSync(symPath, 'utf8');
  const nameToWire = new Map();
  const wireToName = new Map();
  let maxWire = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const parts = line.split(',');
    const wire = Number(parts[1]);
    const name = parts[3];
    if (wire >= 0) {
      nameToWire.set(name, wire);
      if (!wireToName.has(wire)) wireToName.set(wire, name);
      if (wire > maxWire) maxWire = wire;
    }
  }
  return { nameToWire, wireToName, maxWire };
}

function parseWtnsBytes(wtnsMem) {
  const bytes = Buffer.from(wtnsMem.data.buffer, wtnsMem.data.byteOffset, wtnsMem.data.byteLength);
  let offset = 12, hdr = null, vals = null;
  const count = bytes.readUInt32LE(8);
  for (let i = 0; i < count; i++) {
    const id = bytes.readUInt32LE(offset);
    const sz = Number(bytes.readBigUInt64LE(offset + 4));
    const slice = bytes.subarray(offset + 12, offset + 12 + sz);
    if (id === 1) hdr = slice;
    if (id === 2) vals = slice;
    offset += 12 + sz;
  }
  assert(hdr && vals);
  const fieldBytes = hdr.readUInt32LE(0);
  const nWires = hdr.readUInt32LE(4 + fieldBytes);
  return { bytes, hdr, vals, fieldBytes, nWires };
}

function buildMappedFormalWitness(formalName, diagWtnsMem, diagSymPath) {
  const formalSymPath = path.join(BUILD, formalName, `${formalName}.sym`);
  const formalSym = parseSymToMap(formalSymPath);
  const diagSym = parseSymToMap(diagSymPath);
  const diagParsed = parseWtnsBytes(diagWtnsMem);

  // Read formal .r1cs header to get exact nWires of production .r1cs
  const r1csBytes = fs.readFileSync(path.join(BUILD, formalName, formalName+'.r1cs'));
  let off = 12, r1csHdr = null;
  const cnt = r1csBytes.readUInt32LE(8);
  for (let i = 0; i < cnt; i++) {
    const id = r1csBytes.readUInt32LE(off);
    const sz = Number(r1csBytes.readBigUInt64LE(off + 4));
    if (id === 1) r1csHdr = r1csBytes.subarray(off + 12, off + 12 + sz);
    off += 12 + sz;
  }
  const fieldBytes = r1csHdr.readUInt32LE(0);
  const formalNWires = r1csHdr.readUInt32LE(4 + fieldBytes);
  assert.equal(fieldBytes, diagParsed.fieldBytes);

  // Construct new binary .wtns buffer with exact formalNWires
  const headerPayload = Buffer.from(diagParsed.hdr);
  headerPayload.writeUInt32LE(formalNWires, 4 + fieldBytes);
  const valsPayload = Buffer.alloc(formalNWires * fieldBytes);
  // Wire 0 is always constant 1
  valsPayload[0] = 1;

  let mappedCount = 1;
  let unmapped = 0;
  for (let w = 1; w < formalNWires; w++) {
    const sname = formalSym.wireToName.get(w);
    if (!sname) { unmapped++; continue; }
    const dw = diagSym.nameToWire.get(sname);
    if (dw === undefined) { unmapped++; continue; }
    diagParsed.vals.copy(valsPayload, w * fieldBytes, dw * fieldBytes, (dw + 1) * fieldBytes);
    mappedCount++;
  }

  // Assemble wtns binary container (magic "wtns", version 2, 2 sections)
  const totalLen = 12 + 12 + headerPayload.length + 12 + valsPayload.length;
  const out = Buffer.alloc(totalLen);
  out.write('wtns', 0, 'ascii');
  out.writeUInt32LE(2, 4);
  out.writeUInt32LE(2, 8);
  let p = 12;
  out.writeUInt32LE(1, p); out.writeBigUInt64LE(BigInt(headerPayload.length), p + 4); p += 12;
  headerPayload.copy(out, p); p += headerPayload.length;
  out.writeUInt32LE(2, p); out.writeBigUInt64LE(BigInt(valsPayload.length), p + 4); p += 12;
  valsPayload.copy(out, p);

  return {
    wtns: { type: 'mem', data: new Uint8Array(out) },
    formalNWires,
    mappedCount,
    unmapped,
  };
}


async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zkfw-overlap-r1cs-'));
  const sources = path.join(tmp, 'circuits');
  const output = path.join(tmp, 'compiled');
  fs.mkdirSync(sources); fs.mkdirSync(output);
  for (const name of fs.readdirSync(path.join(HERE, 'circuits'))) {
    let source = fs.readFileSync(path.join(HERE, 'circuits', name), 'utf8');
    if (name === 'fw_delta_light_tpl.circom') {
      for (const term of ['rcNew[u].is_deny', 'prioLE[u].out', 'boxCont[u].out']) {
        const target = 'need_mono[u] * (1 - '+term+') === 0;';
        assert(source.includes(target));
        source = source.replace(target, '// Diagnostic witness only: '+target);
      }
    }
    fs.writeFileSync(path.join(sources, name), source);
  }
  fs.copyFileSync(path.join(HERE, 'circuits_n128', NAME+'.circom'), path.join(sources, NAME+'.circom'));
  fs.cpSync(path.join(HERE, 'circomlib'), path.join(tmp, 'circomlib'), {recursive:true});
  process.chdir(tmp);
  const runner = new CircomRunner({
    args: ['circuits/'+NAME+'.circom', '-l', 'circuits', '-l', 'circomlib',
      '--r1cs', '--wasm', '--sym', '--O0', '-o', 'compiled'],
    env: process.env, preopens: {'.': '.'},
    bindings: {...bindings, fs, path: path.posix},
  });
  await runner.execute(fs.readFileSync(path.join(DEPS, 'circom2/circom.wasm')));
  const wasm = path.join(output, NAME+'_js', NAME+'.wasm');
  const sym = path.join(output, NAME+'.sym');
  const results = {};
  let wires = null;
  for (const kind of ['positive','malicious']) {
    const input = JSON.parse(fs.readFileSync(path.join(__dirname, 'negative', kind+'_input.json')));
    const diag = {type:'mem'};
    await snarkjs.wtns.calculate(input, wasm, diag);
    const mapped = buildMappedFormalWitness(NAME, diag, sym);
    assert.equal(mapped.unmapped,0);
    const satisfied = await snarkjs.wtns.check(path.join(BUILD, NAME, NAME+'.r1cs'), mapped.wtns,
      {info(){},debug(){},warn(){},error(){}});
    assert.equal(satisfied,kind==='positive');
    results[kind] = satisfied;
    wires = mapped;
  }
  const report = {
    complete:true, circuit:NAME, unmapped_wires:wires.unmapped,
    mapped_wires:wires.mappedCount, formal_wires:wires.formalNWires,
    positive_control_satisfied:results.positive, malicious_witness_satisfied:results.malicious,
    production_r1cs_sha256:crypto.createHash('sha256').update(
      fs.readFileSync(path.join(BUILD, NAME, NAME+'.r1cs'))).digest('hex'),
    diagnostic_only_omitted_checks:['new DENY action','nondecreasing coverage priority','box containment'],
    method:'O0 diagnostic witness mapped by exact signal name to the unchanged O2 production R1CS',
  };
  fs.writeFileSync(path.join(__dirname,'negative/production_r1cs_check.json'),JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report));
  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
}
main().then(()=>process.exit(0)).catch(err=>{console.error(err);process.exit(1);});
