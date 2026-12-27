# Two-tier targeting: design

Status: draft, awaiting the owner's approval (2026-12-26).

## Intent
Spend a scan's requests where an input shows it can answer. Every input is still tested; an input that shows no
reaction gets a short set of tests instead of the full one. Requests saved are a gain only if no detection is lost.

**Goals:** fewer requests on the OWASP Benchmark and DVWA with every current detection kept and no new false
positive; inputs that react are tested first, so a scan cut off by a limit has covered the likelier ones.
**Non-goals (first version):** new payloads or deeper variants for reacting inputs; learning from earlier scans.
**Anti-goals:** skipping inputs outright; a short set shaped to the Benchmark's test cases.

## What is known
- A throwaway probe run (2026-12-26) over 30,745 Benchmark inputs: 51% showed no reaction at all. 68 of them, all form
  fields, still had a flaw (87 of 833 input-level findings). Skipping them is ruled out.
- Those findings came from few tests: `'` (SQL error), `' AND 1=2-- -` and `' AND '1'='2` (boolean),
  `../../../../../../../../dev/null` and `.../etc/passwd` (path), one shape each for XSS and command injection.
- The engine already judges an input *inert* from the unmodified request and the first checks' probes, at no extra
  cost, and skips the boolean checks on it (`crates/bosun-active/src/inert.rs`).
- The probe run judged reaction with its own probes, not the engine's. **How many flaws sit on inputs the engine calls
  inert, and how many requests go to them, is not yet measured.**

## Approaches
| | Trade-off |
|---|---|
| **A. Two tiers (chosen by the owner)** | Saves on quiet inputs; an application could hide a flaw only the full set finds |
| B. Reorder only | Loses nothing, saves nothing unless a limit cuts the scan |
| C. Skip quiet inputs | Largest saving; loses about 10% of input-level findings |

## Design
1. **Measure first.** Record per unit whether the engine judged it quiet, and requests and findings per check, then run
   DVWA and the Benchmark. If quiet inputs take under about a quarter of the requests, stop and report: the change
   would not be worth its risk.
2. **One judgment.** "Quiet" extends the inert judgment: the page steady over two plain requests, and every first probe
   answered the same (status and body, reflection removed), with no reflection of the marker and no error text.
   Anything uncertain is not quiet.
3. **Short set for quiet inputs.** Per flaw class, the textbook tests: one that prints or errors, and one control pair
   where the check is differential. Time-based tests stay, one variant each, because a blind flaw is quiet by nature.
   The exact lists are chosen from each class's standard forms, then checked against the measurement, not derived from
   it. Checks not listed run as they do now.
4. **Order.** All units send their first probes before any unit goes on; reacting units then run first. The first
   probes are ones the scan already sends.
5. **Off switch.** The existing `prune` option off means every input gets the full set.
6. **Report.** The scan says how many inputs got the short set, as it does for skipped units.

## Constraints
- Every finding keeps its current proof and re-verification.
- No new dependency. No change to scope checks or what may be sent to a non-test system.
- `docs/threat-model.md` needs no change unless an option is added.

## Proof
- Unit tests for the judgment (quiet, uncertain, unsteady page) and for which tests each tier sends.
- A testbed page with a flaw on a quiet input, one per class the short set covers, and a safe twin.
- Benchmark and DVWA before and after: no lost detection, no new false positive, requests and time recorded in
  `docs/benchmarks.md`.

## Left to the builder
The data structures for holding a unit between the first probes and the rest, and the counter names.
