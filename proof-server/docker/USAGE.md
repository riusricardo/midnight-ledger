# Running the GPU proof server

`ricardomnf/midnight-proof-server-gpu` is the Midnight proof server with CUDA acceleration. It is a
drop-in replacement for upstream's `midnightntwrk/proof-server` of the same version: the same HTTP
API, command line, environment variables, port and parameter directory. It proves on the GPU, and
on the CPU only when started with `MIDNIGHT_DEVICE=cpu` (then it proves like upstream's image):
without a usable GPU and without that setting it does not start.

Choose the version by the network's ledger: `10.0.0-rc.2` is the proof server of the Ledger 10
release candidate, `9.0.2` (and `latest`) that of Ledger 9. The built-in circuits' keys differ between
the two, so a network accepts the Zswap and Dust proofs of its own ledger's server only: for Ledger 10,
name `10.0.0-rc.2`, not `latest`.

## Requirements

- A Linux host, x86-64 (`linux/amd64`) or 64-bit ARM server (`linux/arm64`), or Windows with Docker
  Desktop on WSL 2 ([Windows](#windows)). Docker pulls the right platform by itself.
- An NVIDIA GPU, Maxwell or newer, with a driver that supports CUDA 12 (R525 or newer). A GPU newer
  than the image also needs a driver that supports it.
- On Linux, Docker with the [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html).
  Check it with:

  ```bash
  docker info | grep -i nvidia     # the "nvidia" runtime is listed
  docker run --rm --gpus all --entrypoint nvidia-smi ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2
  ```

## Start

```bash
docker run -d --name midnight-proof-server --restart unless-stopped \
  --gpus all -p 6300:6300 \
  -v proof-server-params:/var/cache/midnight/zk-params \
  -v proof-server-gpu:/var/cache/midnight-gpu \
  ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2
```

| Part | Why |
|---|---|
| `--gpus all` | gives the container the GPU; without it the server starts only with `-e MIDNIGHT_DEVICE=cpu` |
| `--restart unless-stopped` | starts the server again after a crash or a reboot |
| `-p 6300:6300` | the API port; `-p 8080:6300` publishes it on host port 8080 instead |
| `proof-server-params` volume | keeps the downloaded public parameters and proving keys across containers |
| `proof-server-gpu` volume | keeps the GPU calibration, measured once on the first start |

Options go after the image name, as with upstream's image, for example
`... ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2 --num-workers 4`. A command that is not an option
runs as given: `... ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2 midnight-proof-server --help`.

The first start with an empty parameters volume downloads the parameters and the built-in circuits'
proving keys before the server reports ready; later starts only verify them. Then it initializes the
GPU and, on the first start, measures the GPU calibration once.

The same with Docker Compose:

```yaml
services:
  proof-server:
    image: ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2
    container_name: midnight-proof-server
    restart: unless-stopped
    ports:
      - "6300:6300"
    volumes:
      - proof-server-params:/var/cache/midnight/zk-params
      - proof-server-gpu:/var/cache/midnight-gpu
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
volumes:
  proof-server-params:
  proof-server-gpu:
```

## Windows

The image is a Linux image. On Windows it runs in WSL 2, the engine Docker Desktop uses by default,
and NVIDIA's Windows driver gives WSL 2 the GPU. Windows has not been tested with this image yet.

1. Windows 10 or 11, with WSL up to date (`wsl --update` in PowerShell).
2. The current NVIDIA driver for Windows. It serves CUDA inside WSL 2: do not install an NVIDIA
   driver inside WSL.
3. [Docker Desktop](https://docs.docker.com/desktop/features/gpu/) with the WSL 2 based engine; its
   GPU support needs no NVIDIA Container Toolkit.
4. The same command, on one line for PowerShell:

   ```powershell
   docker run -d --name midnight-proof-server --restart unless-stopped --gpus all -p 6300:6300 -v proof-server-params:/var/cache/midnight/zk-params -v proof-server-gpu:/var/cache/midnight-gpu ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2
   ```

The container sees the CPUs and memory WSL 2 gives its virtual machine (set in
`%UserProfile%\.wslconfig`), so `--num-workers auto` counts those.

On macOS, Docker has no access to NVIDIA GPUs: the image runs there on the CPU, with
`-e MIDNIGHT_DEVICE=cpu` (the `linux/arm64` image on Apple silicon).

## Check that it runs on the GPU

```bash
curl -s localhost:6300/health     # {"status":"ok",...}: the server answers
curl -s localhost:6300/ready      # {"status":"ok","jobsProcessing":..,"jobsPending":..,"jobCapacity":..}
                                  # HTTP 503 with "busy" while the job queue is full
curl -s localhost:6300/version
docker logs midnight-proof-server 2>&1 | grep -E 'GPU|calibration|Proof workers'
```

A start on the GPU logs each proof line (the version of the proof system a circuit was compiled for)
and the calibration they share:

```
GPU proving backend for midnight-proofs 0.9.x (IR v4) initialized
GPU proving backend for midnight-proofs 0.8.x (IR v2.2 and v3) initialized
GPU proving backend for midnight-proofs 0.7.x (IR v2.0 and v2.1) initialized
GPU calibration: calibrated: MSM crossover K.., NTT crossover K..
...
Proof workers: N (auto: one per available CPU, N available)
```

While it proves, `nvidia-smi` on the host lists the server's process.

Nothing is proved on the CPU in place of the GPU. Without a usable GPU the server logs
`GPU proving cannot start: ...` (the device, the cause and the CPU setting) and exits before it
listens. A GPU operation that fails while proving fails its proof: the request is answered with
HTTP 503 (the GPU is out of memory or gone) or 500, the body names the kind of failure, and the
log has the cause:

```bash
docker logs midnight-proof-server 2>&1 | grep -c "failed on the GPU"     # 0 when all is well
```

One exception: in a circuit of IR v2.0 or v2.1 (contracts compiled before IR v2.2) the failure is
answered with HTTP 400, with the cause in the body and not in the log.

## Day to day

```bash
docker logs -f midnight-proof-server        # follow the log
docker restart midnight-proof-server
docker stop midnight-proof-server
docker start midnight-proof-server
docker update --restart unless-stopped midnight-proof-server   # add the restart policy later
```

## GPU calibration

The server routes each operation to the GPU or the CPU by its size. The sizes where the GPU starts
to pay off (the crossovers) and the MSM window sizes depend on the machine, so the server measures
them on its first start and stores them in `/var/cache/midnight-gpu` (`MIDNIGHT_AUTOTUNE_CACHE`).
Later starts read the file. The file is keyed by the GPU's memory size and the CPU count, and an
image whose calibration format changed measures again by itself.

```bash
# the values in effect (exit code 0: a calibration is in effect; 2: none, e.g. no GPU visible)
docker exec midnight-proof-server midnight-proof-server autotune --show

# measure again, e.g. after changing the GPU or the driver: with the server stopped, so that
# nothing else uses the GPU or the CPUs while it measures
docker stop midnight-proof-server
docker run --rm --gpus all -v proof-server-gpu:/var/cache/midnight-gpu \
  ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2 midnight-proof-server autotune --refresh
docker start midnight-proof-server
```

`-e MIDNIGHT_AUTOTUNE=refresh` measures again at every start; `-e MIDNIGHT_AUTOTUNE=0` uses
built-in values and never measures.

## Configuration

Each option can also be given as its environment variable (`-e NAME=value`).

| Option | Variable | Default | Meaning |
|---|---|---|---|
| `--num-workers` | `MIDNIGHT_PROOF_SERVER_NUM_WORKERS` | `auto` | proofs proved at once; `auto` is one per CPU available to the container (at least 2) |
| `--job-capacity` | `MIDNIGHT_PROOF_SERVER_JOB_CAPACITY` | `auto` | requests that may wait for a worker; more are refused with HTTP 429. `auto` is 8 per worker and at least 10; a number is used as given (0: no limit) |
| `--job-timeout` | `MIDNIGHT_PROOF_SERVER_JOB_TIMEOUT` | 600 | seconds a job may take |
| `--params-cache-mib` | `MIDNIGHT_PROOF_SERVER_PARAMS_CACHE_MIB` | 512 | prover parameters kept in memory between proofs (0: none; proofs running at once share them all the same) |
| `--no-fetch-params` | `MIDNIGHT_PROOF_SERVER_NO_FETCH_PARAMS` | off | never download parameters (see below) |
| `-v`, `--verbose` | `MIDNIGHT_PROOF_SERVER_VERBOSE` | off | debug logging, for troubleshooting. A request is logged by its size alone |
| `-p`, `--port` | `MIDNIGHT_PROOF_SERVER_PORT`, else `PORT` | 6300 | the port inside the container |
| | `MIDNIGHT_DEVICE` | `auto` | `auto`: each operation on the GPU or the CPU by size; `gpu` or `cpu` forces one. `auto` and `gpu` need a usable GPU |
| | `MIDNIGHT_GPU_DEVICE` | 0 | which of the GPUs the container sees |
| | `MIDNIGHT_GPU_MEMORY_MB` | the memory free at start-up, less a reserve | the most GPU memory the server plans with, in MiB, for a GPU it shares ([below](#sharing-the-gpu)); it only lowers the default |
| | `MIDNIGHT_AUTOTUNE` | on | `0`: built-in calibration; `refresh`: measure at every start |
| | `MIDNIGHT_PARAM_SOURCE` | `https://srs.midnight.network/` | where parameters are downloaded from |

Size `--num-workers` to the proofs your clients send at once, within the host memory their largest
proofs need together; workers beyond that have nothing to do. Clients send a transaction's proofs
together, and requests beyond `--job-capacity` are refused, so the capacity follows the workers
unless you set it. A waiting request holds its body in memory: with large key material in the
requests, set a capacity the host's memory can hold.

A contract with a large key needs memory on the host as well as on the GPU. A proof holds its key there,
and the server keeps the keys of the last contracts after their proofs, up to five for each proof line,
whatever their size. Prove your largest contracts once and look at the container's memory before you limit
it, and raise `--job-timeout` if such a proof takes longer than the default.

## Choosing the GPU

```bash
--gpus device=1             # give the container only the second GPU (it appears as GPU 0 inside)
-e MIDNIGHT_GPU_DEVICE=1    # or give it all GPUs and pick one
-e MIDNIGHT_DEVICE=cpu      # prove on the CPU only (the one setting that needs no GPU)
```

One server uses one GPU. For several GPUs, run one container per GPU, each with its own
`--gpus device=N`, port and calibration volume.

## Sharing the GPU

A server plans with the memory that is free on the GPU when it starts. A program that starts later finds
little left, and what it takes is missing from the server's plan. When other programs, or a second proof
server, use the same GPU, give each server a limit:

```bash
-e MIDNIGHT_GPU_MEMORY_MB=8192     # plan with at most 8 GiB of the GPU's memory
docker logs midnight-proof-server 2>&1 | grep 'GPU memory to plan with'     # what is in effect
```

Within the limit, proofs that run together wait for each other's memory, and an operation that does not
fit whole runs in parts, which takes longer. A circuit too large for the limit fails (HTTP 503 or 500),
and a limit too small for any proof is not noticed at the start, so prove your largest contract once after
setting it. The GPU driver's own memory for each server comes on top of the limit. A value that is not a
positive number stops the start.

## Parameters and keys

The parameters directory is `/var/cache/midnight/zk-params` (`MIDNIGHT_PP`). At start-up the server
makes sure the parameters for k = 10 to 15 and the proving keys of the built-in circuits (Zswap
spend, output and sign, Dust spend) are there, downloads what is missing and checks every file
against its pinned hash. Contract circuits of a larger size need larger parameters; fetch them ahead
of the first proof that needs them:

```bash
curl -s localhost:6300/fetch-params/16      # k from 0 to 25
```

Offline hosts: fill the directory elsewhere (for example from `~/.cache/midnight/zk-params` of a
machine that ran a proof server), mount it read-only and turn fetching off; every file must then
already be there.

```bash
docker run -d ... -v /srv/zk-params:/var/cache/midnight/zk-params:ro \
  ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2 --no-fetch-params
```

## Upgrading

```bash
docker pull ricardomnf/midnight-proof-server-gpu:<version>
docker rm -f midnight-proof-server
docker run -d --name midnight-proof-server ... ricardomnf/midnight-proof-server-gpu:<version>
```

Use the same `docker run` options as before. The volumes keep the parameters and the calibration.
Tags: `<version>` is the newest build of that upstream release, for both platforms; `-amd64` / `-arm64`
after it selects one. `latest` is the newest build for Ledger 9. A later build of a version replaces it
under the same tag, so in production name the image by its digest (`...@sha256:...`, which `docker pull`
prints).

## Troubleshooting

| Symptom | Check |
|---|---|
| The container exits with `GPU proving cannot start` | the line names the cause. `--gpus all` given? The NVIDIA Container Toolkit installed (`docker info \| grep -i nvidia`)? `docker run --rm --gpus all --entrypoint nvidia-smi <image>` sees the GPU? To prove on the CPU, set `-e MIDNIGHT_DEVICE=cpu` |
| HTTP 503 or 500 from `/prove`, `failed on the GPU` in the log | the log line names the operation and the error. Out of device memory: proofs that run together wait for each other's memory, so another program holds it (`nvidia-smi` lists them), or the circuit is too large for the GPU or for `MIDNIGHT_GPU_MEMORY_MB`. `--params-cache-mib 0` frees what the parameters of earlier proofs keep |
| `autotune --show` exits with 2 | no calibration in effect: no GPU visible to the container, or `MIDNIGHT_AUTOTUNE=0` |
| HTTP 429 from `/prove` | the job queue is full: raise `--job-capacity` or the workers |
| `/ready` answers 503 | all workers busy and the queue full; it answers 200 again when jobs finish |
| Slow first start | the parameters and keys are downloading (empty parameters volume) |
| `nvidia-smi` on the host fails | a host problem (driver, power, PCIe); the container cannot fix it. Restart the host |

## What is in the image

```bash
docker inspect --format '{{json .Config.Labels}}' ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2
docker run --rm --entrypoint cat ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2 /opt/midnight-gpu/BUILD_MANIFEST
docker run --rm --entrypoint cat ricardomnf/midnight-proof-server-gpu:10.0.0-rc.2 /opt/midnight-gpu/backend/BUILD_INFO
```

The labels name the commits the image was built from (this repository, the CUDA backend and the three
proof-system forks); `BUILD_MANIFEST` lists the platform, the pinned dependencies and the compilers;
`BUILD_INFO` lists the backend's build options and the GPU architectures its libraries carry. How the
image is built: [README.md](README.md).
