# SLPS: A Lattice-Based Proxy Signature Scheme for Vehicular Networks

**Weizhi Wang, Zhidong Xiong, Chenxi Sun, Mengdi Zhao, and Huiyan Chen**

This repository contains the SLPS v2 research implementation in C, a demonstration, protocol tests, and benchmark tools for Windows and Linux, including Raspberry Pi.

The code base is built upon the implementation available at [https://github.com/pq-crystals/dilithium](https://github.com/pq-crystals/dilithium)

[Quick start](#quick-start) · [Results from the paper](#results-from-the-paper) · [Run the benchmark](#run-the-benchmark) · [C interface](#c-interface-and-receiver-checks)

## What SLPS does

A roadside unit (RSU) can sign its own status reports and issue road-event warnings on behalf of a traffic authority. The two operations use the same RSU key pair in the application described in the paper.

- **Ordinary signing.** The RSU signs a status report. The management platform verifies it with the RSU public key.
- **Delegated signing.** The traffic authority signs a credential that binds the authority, the RSU, and a delegation warrant. The RSU uses its own secret key and the credential to sign a warning. A vehicle checks the credential, proxy signature, and authorization context before acting on the warning.

The RSU stores its own secret key and the public credential. It needs no additional delegated secret key. SLPS uses its own signatures, credentials, and key encodings. It does not implement the standardized ML-DSA wire format.

## Quick start

Run the commands below from the repository root, where [Makefile](Makefile) and [slps-v2.sln](slps-v2.sln) are located.

### Linux and Raspberry Pi OS

On Debian-based systems, install the build and benchmark tools.

```bash
sudo apt update
sudo apt install -y build-essential bash python3 ripgrep util-linux binutils coreutils
make
./build-v2/slps-demo-m2
make test
```

By default, `make` builds the demo and the index-based benchmark for mode 2. To build the other modes, run `make MODE=3` or `make MODE=5`. For example, `make MODE=5` produces `build-v2/slps-demo-m5` and `build-v2/slps-bench-m5`.

`make test` runs [run_tests.sh](run_tests.sh) for **all three modes**. It builds and runs the protocol tests, exercises the 100-seed benchmark with one measured repetition per seed, and checks the demo output. Logs and CSV files go to `build-v2/tests/`. If a step fails, inspect the corresponding build, test, or progress log there.

### Windows with Visual Studio

Install the **Desktop development with C++** workload and a Windows SDK. Open `slps-v2.sln`, select **Release | x64**, and build the solution. Alternatively, use **Developer PowerShell for Visual Studio** from the repository root.

```powershell
msbuild .\slps-v2.sln /p:Configuration=Release /p:Platform=x64 /m
.\build-vs\x64\Release\slps-tests.exe
.\build-vs\x64\Release\slps-demo.exe
```

The solution builds `slps-core`, `slps-demo`, `slps-tests`, `slps-bench`, and `slps-bench-hex`. The project files select v143 for Visual Studio 2022 and v145 for Visual Studio 18. They explicitly define `DILITHIUM_MODE=2`. To switch modes in Visual Studio, update that definition consistently in all five projects and rebuild the solution.

If the Release link fails with `LNK1101` for `MSPDB140.DLL`, try a build without linker debug information in a fresh Developer PowerShell session. Close that session afterwards to discard the temporary setting.

```powershell
$env:_LINK_ = '/DEBUG:NONE /INCREMENTAL:NO'
msbuild .\slps-v2.sln /p:Configuration=Release /p:Platform=x64 /m:1
```

### Check the result

A successful mode 2 test run starts its summary with the following text.

```text
PASS mode=2 checks=776
```

Look for all three verification results in the demo output.

```text
User-Verify: SUCCESS
Credential-Verify: SUCCESS
Agent-Verify: SUCCESS
```

Check the output for `FAILURE` as well. The demo returns zero even if a verification step reports failure. Use the test executable for an automated pass/fail check.

The [tests](tests/test_slps_v2.c) cover domain separation, challenge hashing, hint serialization, deterministic signing, empty and long inputs, altered messages and credentials, malformed lengths, and buffer capacity checks.

## Results from the paper

The following tables reproduce the results reported in *SLPS: A Lattice-Based Proxy Signature Scheme for Vehicular Networks*. The paper labels the three SLPS parameter sets ML-DSA-44, ML-DSA-65, and ML-DSA-87. They correspond to build modes 2, 3, and 5, respectively.

### Data structure sizes and warning payload (bytes)

Table III gives the sizes of the individual components. Table IV gives the combined payload when a warning carries both the proxy signature and the credential.

| Component | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | ---: | ---: | ---: |
| Public parameters | 32 | 32 | 32 |
| Public key | 2,944 | 4,416 | 5,888 |
| Secret key | 864 | 1,504 | 1,536 |
| User signature | 2,336 | 2,912 | 4,064 |
| Base credential | 2,400 | 2,976 | 4,128 |
| Proxy signature | 2,880 | 3,680 | 5,088 |
| **Proxy signature + base credential** | **5,280** | **6,656** | **9,216** |

Add the length of the delegation warrant once to the base credential or combined payload. The totals exclude the warning message, external identity and key references, certificates, and transport headers. For buffer allocation, use the definitions in [slps.h](slps.h) and [slps_packing.h](slps_packing.h) and call `slps_credential_bytes(mwlen)` for the credential.

### Mean computation times (µs)

The paper reports 1,000 executions for each of 100 seeds per parameter set on each platform. Both platforms used GCC with `-O3`. Timings on other machines can vary with the CPU, compiler, and system load.

**Table V · Linux desktop, Intel Core i9-14900K, GCC 13.2.0**

| Operation or workflow | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | ---: | ---: | ---: |
| Setup | 0.20 | 0.20 | 0.21 |
| UserKeyGen (principal) | 39.92 | 66.24 | 107.24 |
| UserKeyGen (agent) | 39.87 | 66.03 | 107.22 |
| UserSign | 99.10 | 150.58 | 231.12 |
| UserVerify | 56.77 | 89.82 | 144.35 |
| PrincipalAuth | 107.80 | 159.69 | 233.96 |
| CredentialVerify | 65.46 | 103.78 | 158.05 |
| AgentSign | 134.09 | 192.88 | 285.87 |
| AgentVerify | 72.57 | 112.46 | 170.49 |
| **Delegated warning** | **272.12** | **409.12** | **614.41** |
| **Standard status report** | **155.87** | **240.40** | **375.47** |

**Table VI · Raspberry Pi 5 Model B, quad-core ARM Cortex-A76**

| Operation or workflow | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | ---: | ---: | ---: |
| Setup | 0.67 | 0.69 | 0.70 |
| UserKeyGen (principal) | 124.69 | 214.40 | 334.94 |
| UserKeyGen (agent) | 124.71 | 214.28 | 335.09 |
| UserSign | 306.12 | 467.69 | 704.34 |
| UserVerify | 178.62 | 282.93 | 438.15 |
| PrincipalAuth | 333.61 | 493.92 | 711.10 |
| CredentialVerify | 204.53 | 321.67 | 491.13 |
| AgentSign | 412.47 | 589.50 | 863.10 |
| AgentVerify | 223.38 | 348.30 | 524.01 |
| **Delegated warning** | **840.38** | **1,259.47** | **1,878.24** |
| **Standard status report** | **484.74** | **750.62** | **1,142.49** |

The delegated warning includes AgentSign, CredentialVerify, and AgentVerify. The standard status report includes UserSign and UserVerify. Both totals cover online cryptographic computation only. They exclude setup, key generation, credential issuance, radio transmission, and application policy checks.

## Run the benchmark

### Fixed set of 100 seeds

Use [run_slps_benchmark.sh](run_slps_benchmark.sh) on Linux to collect timings for modes 2, 3, and 5 sequentially. The script compiles [slps_bench_hex.c](slps_bench_hex.c) with GCC and pins each run to one logical CPU. Check the CPUs available to your shell with `taskset -pc $$`. Replace CPU 0 below if it is unavailable.

```bash
# Short check with one measured repetition per seed
SLPS_CPU=0 SLPS_REPS=1 bash run_slps_benchmark.sh

# Full run with 1,000 measured repetitions per seed
SLPS_CPU=0 SLPS_REPS=1000 bash run_slps_benchmark.sh
```

Each invocation prints `RESULT_DIR` and creates a fresh directory under `$HOME/runs/`. To choose the location, pass a new directory name as the first argument. Its parent must already exist.

- [rand_slps_cross.txt](rand_slps_cross.txt) contains 100 distinct public seeds, one hexadecimal string per line. The runner accepts a replacement file through `SLPS_SEED_FILE` with the same format and count.
- For each seed, the driver excludes 10 warm-up runs, then measures the requested repetitions. The full run records **100,000 workflows per mode**. Repetitions reuse the same inputs.
- The script records the compiler, CPU, build flags, and file hashes in `environment.txt`. It uses `-O3 -std=gnu99` and adds `-march=native` on x86-64 or `-mcpu=native` on supported ARM hosts.

| Output | What to check |
| --- | --- |
| `summary.csv` | One row per mode with mean times in microseconds, iteration counts, and failed runs |
| `m2-runs.csv`, `m3-runs.csv`, `m5-runs.csv` | Per-run timings in nanoseconds, iteration counts, and failure masks |
| `m*-per-seed.csv`, `m*-summary.csv` | Means by seed and by mode |
| `verification.json` | Recomputed aggregates and failure counts from [verify_slps_benchmark.py](verify_slps_benchmark.py) |

Check that `failed_runs` is zero and `raw_and_per_seed_and_overall_means_match` is true in every mode. The threshold counter records runs in which any of the three sampling loops took more than three iterations. Those runs remain in the averages. Use normal Python execution because the verifier relies on assertions.

On Windows, run the fixed-seed driver directly for the mode selected in Visual Studio. The following example writes a short run to a fresh directory.

```powershell
$out = New-Item -ItemType Directory -Path ".\build-vs\run-$(Get-Date -Format yyyyMMdd-HHmmss)"
.\build-vs\x64\Release\slps-bench-hex.exe .\rand_slps_cross.txt 1 "$($out.FullName)\m2"
```

The last argument is a file prefix. Use a fresh prefix for each run. The standalone driver writes the per-mode CSV files. The Linux wrapper additionally combines modes and runs the Python verifier.

### Interpret the timings

To compare a local run with Tables V and VI, add the following columns from the same row of `summary.csv`.

| Path | Mean computation time in microseconds |
| --- | --- |
| Ordinary status report | `user_sign_us + user_verify_us` |
| Delegated road-event warning | `agent_sign_us + credential_verify_us + agent_verify_us` |

`total_us` measures the entire driver workflow, including setup, two key generations, credential issuance, and both signing paths. The driver uses a fixed message and example warrant. It exercises ordinary signing with the principal key and proxy signing with the agent key.

### Explore individual inputs

[bench.c](bench.c) is a separate tool for scanning deterministic **decimal indices**. For example, scan 1,000 indices starting at zero with a limit of five iterations per sampling loop.

```bash
./build-v2/slps-bench-m2 scan 0 1000 5 1
printf '0\n1\n' > build-v2/indices.txt
./build-v2/slps-bench-m2 time build-v2/indices.txt 10
```

The Windows executable is `build-vs\x64\Release\slps-bench.exe`. The four scan arguments are the first index, count, threshold, and verbosity. The final `S` record reports scanned, failed, and qualifying counts. The `time` command expects one decimal index per line followed by a repetition count. Use the hex driver above for `rand_slps_cross.txt`. Timing only qualifying indices measures a selected subset.

## C interface and receiver checks

Use [slps.h](slps.h) for the public API and [slps_packing.h](slps_packing.h) for serialization helpers and `SLPS_USERSIGBYTES`. Verification functions return zero on success and a nonzero value on failure.

| Operation | C function |
| --- | --- |
| Setup | `slps_setup` |
| UserKeyGen | `slps_user_key_gen` |
| UserSign | `slps_user_sign` |
| UserVerify | `slps_user_verify` |
| PrincipalAuthorizeAgent | `slps_principal_authorize_agent` |
| CredentialVerify | `slps_credential_verify` |
| AgentSign | `slps_agent_sign` |
| AgentVerify | `slps_agent_verify` |

The implementation separates ordinary signing, credential issuance, and proxy signing with tags `0x00`, `0x01`, and `0x02`. Proxy signing includes the credential challenge in the message digest. Signing and authorization are deterministic. Their legacy seed arguments are ignored. Setup and key generation consume seed inputs.

**A successful call to `slps_agent_verify` alone does not authorize a warning.** The paper's composite receiver rule spans the C primitives and application logic.

1. Resolve trusted public keys for the expected principal and agent. Pass both expected identities to `slps_credential_verify` and require success.
2. Require `slps_agent_verify` to succeed for the same key pair and message. Its two legacy identity arguments are ignored.
3. Match the principal challenge in the proxy signature to the one in the verified credential. The unpacking helpers expose both values.
4. Interpret the authenticated warrant and enforce its scope, permitted events, and validity window. Apply the deployment's freshness, replay, and revocation rules before using the warning.

The tests exercise seven hint values. The current proxy verifier does not perform a separate hint-set membership check. The C API treats the warrant as an opaque byte string. The examples use `SLPS warrant: delegate signing` without a terminating NUL. Applications must define their own warrant encoding and policy. The examples do not implement a V2X network or a complete receiver policy.

## Implementation notes

- [config.h](config.h) defaults to mode 2. Compile all translation units with the same mode.
- [slps.c](slps.c) implements the algorithms. [slps_packing.c](slps_packing.c) handles SLPS encodings. [main.c](main.c) demonstrates the API.
- Build the drivers separately. The test file includes `slps.c` directly, so compiling it alongside a second copy of `slps.c` will duplicate definitions.
- The supplied seeds and identities are reproducible test inputs. Never use public benchmark seeds for operational keys. The rejection counters are shared instrumentation, and signing can take multiple attempts. No constant-time or production-readiness claim is made.
