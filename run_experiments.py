"""Run all experiments; raw results and summary use CSV, preserving every sample."""
import argparse
import csv
import itertools
import json
import os
import platform
import random
import statistics as st
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime, timezone
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.exceptions import InvalidTag, InvalidSignature
from aes_modes import MODES, Keys, encrypt, decrypt

OUT = Path("results")
SIZES = (1024, 10*1024, 100*1024, 1024**2, 10*1024**2, 100*1024**2)
def write_csv(name, rows):
    if not rows: raise RuntimeError("no data")
    with (OUT/name).open("w", newline="", encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
def flip(data, offset):
    b=bytearray(data)
    b[offset]^=1
    return bytes(b)
def correctness():
    rows=[]
    for mode in MODES:
        keys=Keys.generate()
        for n in (0,1,15,16,17,31,32,33,1024,4096):
            msg=os.urandom(n)
            packet=encrypt(mode,keys,msg)
            ok=decrypt(mode,keys,packet)==msg
            rows.append(dict(mode=mode,plain_bytes=n,packet_bytes=len(packet),match=ok))
            assert ok
    write_csv("correctness.csv", rows)
    print(f"Correctness: {len(rows)}/{len(rows)} PASS",flush=True)
def tamper():
    rows=[]
    # deliberately use a long fixed-size payload so first block changes don't touch CBC padding
    message=os.urandom(96)
    for mode in MODES:
        keys=Keys.generate()
        packet=encrypt(mode,keys,message)
        offset=12 if mode=="GCM" else 16
        cases=[("original", packet),("iv_or_nonce_bit_flip",flip(packet,0)),
               ("first_ciphertext_bit_flip",flip(packet,offset)),
               ("truncate_one_byte",packet[:-1])]
        if mode!="CBC":
            cases.append(("tag_bit_flip",flip(packet,len(packet)-1)))
        for label,modified in cases:
            try:
                recovered=decrypt(mode,keys,modified)
                status="MATCH" if message==recovered else "ALTERED_PLAINTEXT"
                error=""
            except (InvalidTag,InvalidSignature,ValueError) as exc:
                status="REJECTED"
                error=type(exc).__name__
            rows.append(dict(mode=mode,test=label,status=status,error=error))
            assert status==("MATCH" if label=="original" else
                           "ALTERED_PLAINTEXT" if mode=="CBC" and label in ("iv_or_nonce_bit_flip","first_ciphertext_bit_flip") else "REJECTED")
            print(f"Tamper: {mode:8s} {label:26s} {status} {error}",flush=True)
    write_csv("tamper.csv",rows)
def overhead():
    records=[]
    for mode in MODES:
        keys=Keys.generate()
        for n in (0,1,15,16,17,31,32,33,100,1024,1025,1024**2):
            actual=len(encrypt(mode,keys,os.urandom(n)))
            expected=n+28 if mode=="GCM" else 16 + 16*(n//16+1)+(32 if mode=="CBC-HMAC" else 0)
            assert actual==expected
            records.append(dict(mode=mode,plain_bytes=n,packet_bytes=actual,
                                overhead_bytes=actual-n,expected_packet_bytes=expected))
    write_csv("overhead.csv",records)
def benchmark(repeats):
    rng=random.Random(2026) # only schedules mode order; no cryptographic randomness
    rows=[]
    for n in SIZES:
        msg=os.urandom(n)
        keys={m:Keys.generate() for m in MODES}
        for m in MODES:
            for _ in range(2):
                assert decrypt(m,keys[m],encrypt(m,keys[m],msg))==msg
        for repeat in range(1,repeats+1):
            order=list(MODES); rng.shuffle(order)
            for order_position,m in enumerate(order,1):
                start=time.perf_counter_ns()
                packet=encrypt(m,keys[m],msg)
                mid=time.perf_counter_ns()
                recovered=decrypt(m,keys[m],packet)
                end=time.perf_counter_ns()
                assert recovered==msg
                rows.extend(dict(mode=m,plain_bytes=n,repeat=repeat,order=order_position,direction=direction,elapsed_ns=elapsed)
                            for direction,elapsed in (("encrypt",mid-start),("decrypt",end-mid)))
                del packet,recovered
        print(f"Benchmark: {n:>10,} bytes x {repeats} repeats x 3 modes complete",flush=True)
        del msg
    write_csv("benchmark_raw.csv",rows)
    summary=[]
    for n,m,operation in itertools.product(SIZES,MODES,("encrypt","decrypt")):
        samples=[r["elapsed_ns"]/1e6 for r in rows if r["mode"]==m and r["plain_bytes"]==n and r["direction"]==operation]
        med=st.median(samples)
        summary.append(dict(mode=m,plain_bytes=n,direction=operation,repeats=len(samples),
                            mean_ms=round(st.mean(samples),6),median_ms=round(med,6),
                            std_ms=round(st.stdev(samples),6),min_ms=round(min(samples),6),max_ms=round(max(samples),6),
                            median_mib_s=round((n/1024**2)/(med/1000),3)))
    write_csv("benchmark_summary.csv",summary)
def environment(repeats):
    cpu=subprocess.run(["lscpu"],capture_output=True,text=True,check=True).stdout
    mem=subprocess.run(["free","-h"],capture_output=True,text=True,check=True).stdout
    os_release=Path("/etc/os-release").read_text()
    openssl=subprocess.run(["openssl","version"],capture_output=True,text=True,check=True).stdout.strip()
    info=dict(utc_timestamp=datetime.now(timezone.utc).isoformat(),
        kernel=platform.platform(),python=sys.version,cryptography=cryptography.__version__,
        cryptography_backend=backend.openssl_version_text(),system_openssl=openssl,
        sizes_bytes=SIZES,repeats=repeats,warmups_per_mode_size=2,aes_key_bits=256,
        timing="perf_counter_ns; in-memory packet generation/decryption including IV/nonce, padding and HMAC; no disk I/O, payload generation, key generation or correctness comparison",
        packet_formats={"CBC":"16-byte IV + PKCS7 ciphertext","GCM":"12-byte nonce + ciphertext + 16-byte tag",
                        "CBC-HMAC":"16-byte IV + PKCS7 ciphertext + 32-byte HMAC-SHA256"},
        cpu=cpu,memory=mem,os_release=os_release)
    (OUT/"environment.json").write_text(json.dumps(info,indent=2),encoding="utf-8")
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--repeats",type=int,default=30)
    args=parser.parse_args()
    if args.repeats<2: parser.error("repeats must be >= 2")
    OUT.mkdir(exist_ok=True)
    environment(args.repeats)
    correctness()
    tamper()
    overhead()
    benchmark(args.repeats)
    print("All experiments passed.",flush=True)
if __name__=="__main__":
    main()
