# What `agentsafe proxy` adds to a request

The gateway sits in the path of every request it governs, so the first question an operator asks
is what it costs. [`scripts/benchmark/Overhead.mjs`](../../scripts/benchmark/Overhead.mjs)
measures it, and the [Proxy overhead benchmark](../../.github/workflows/benchmark.yml) workflow
runs it on a GitHub-hosted runner every week, on every pull request that changes it, and on
demand. Each run's summary page shows the table, and its `proxy-overhead` artifact holds the full
result.

## A recent result

[Run 50525283847](https://github.com/decionis/agent-safe-pipeline/actions/runs/50525283847), on
a GitHub-hosted `ubuntu-latest` runner (4 vCPUs, AMD EPYC 7763, 16 GiB, Node.js 22.20.0), runtime
0.11.2, 200 requests per second for 30 seconds on each path after a 5-second warm-up, 6,000
requests per path, no failures:

| Path        | p50 ms | p90 ms | p99 ms | max ms |
| ----------- | -----: | -----: | -----: | -----: |
| direct      |  0.127 |  0.555 |  1.291 |  8.107 |
| passthrough |  0.895 |  1.414 |  2.050 |  6.395 |
| governed    |  3.133 |  4.154 | 11.729 | 48.876 |

At the median the gateway added 0.8 ms to a read it passes through and 3.0 ms to a governed write,
including the decision on loopback. At p99 it added 0.8 ms and 10.4 ms. A single run on a shared
runner; the weekly runs show how much it varies.

## What it measures

Four paths, each at the same constant request rate on loopback:

| Path        | What happens                                                                                                                                                |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| direct      | the load generator calls the upstream itself: the baseline                                                                                                  |
| passthrough | a read through the gateway, which no route governs                                                                                                          |
| governed    | a write through the gateway: the intent captured and hashed, a decision from the local Decionis double, the grant checked, the exact request forwarded once |
| refused     | a write the same double blocks: the gateway answers `403` with `AgentSafe-Execution: NOT_FORWARDED` and nothing reaches the upstream                        |

The overhead is each gateway path's latency less the direct path's, at the same percentile. A
refused write has nothing to subtract: the direct path measures requests that reach the upstream,
while a refused write never does. It is therefore reported as the whole time to the `403`, not as
an added figure: the run summary and the JSON result (`results.refused.p50_ms`) give the refused
path's own p50.

## How it measures

- **An open loop at a constant rate.** Requests go out on a fixed schedule whatever the answers do,
  and each latency is measured from the moment the request was due, not the moment it was sent. A
  slow answer therefore counts against every request queued behind it rather than hiding them
  (coordinated omission).
- **Separate processes.** The upstream and the local Decionis double run in one child process,
  the gateway (the real `agentsafe` binary) in another, and the load generator in a third, so no
  two share an event loop.
- **Every sample is checked.** A governed write must come back `AgentSafe-Execution: FORWARDED`,
  a read `PASSTHROUGH` and a refused write `NOT_FORWARDED` with status `403`; a request that took
  any other path fails the run rather than counting as a fast answer.
- **A warm-up first.** Five seconds on each path before it is measured.

## What it does not measure

- The network between a gateway and Decionis, and the time Decionis takes to decide. The local
  double decides on loopback; a hosted decision adds that round trip. Shadow mode measures it on
  your own traffic ([shadow mode](../shadow-mode.md)).
- Throughput limits. The rate is fixed; the benchmark answers what the gateway adds at that rate,
  not how many requests it can take.
- Your machine. A shared CI runner is noisy, so compare runs with each other rather than reading
  one run as a guarantee.

## Run it yourself

```bash
pnpm --filter @decionis/agent-safe-pipeline build && pnpm --filter @decionis/agentsafe build
node scripts/benchmark/Overhead.mjs --rate 200 --seconds 30 --warmup 5
```

It prints the result as JSON (`agentsafe-proxy-overhead/1`), with the commit, the Node version and
the machine it ran on. Run it on an idle machine: anything else competing for the CPU shows up as
gateway overhead.
