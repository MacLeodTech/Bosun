# API scanning, part 1: one endpoint list from the definition and the live app

Status: approved by the owner, 2026-12-27.

## Intent
Test an API's function and security, from its definition file and from what the running application really calls.
The two matter equally. The file is a map of what should exist; browsing shows what does.

**Goals:** one scan can take both; every variable part of an endpoint is tested; the report says where the live API
does not behave as expected; nothing destructive is sent without consent.
**Non-goals (this part):** access control by record, function and field (part 2); probing old versions and unlisted
endpoints (part 3); resource limits (part 4); WebSocket messages; expected results written by the user.
**Anti-goals:** more write requests than a user agreed to; a "does not match the file" report so noisy it is ignored.

## What happens today
- `bosun scan` either crawls or imports (`--import`), never both.
- An imported file's `{id}` is replaced by an example value and forgotten. Only the last part of a path is tested.
- An optional query parameter with no example is left out, so it is never tested.
- **Every imported method is sent, `DELETE` included, with no `--test-system`.** Measured on 2026-12-27 against a
  local server: 69 `DELETE` requests from one operation. A crawl, by contrast, sends `POST`, `PUT` and `PATCH` only
  with `--post-forms` or `--test-system`, and never `DELETE`.
- History and hand-picked targets were not measured.

## Approaches
| | Trade-off |
|---|---|
| **A. One scan builds one endpoint list from both sources (chosen)** | Coverage and differences come out of one run; the engine needs the list as a structure |
| B. Two scans, compare the reports | Less code; requests sent twice, and no endpoint gets what the other source knows |
| C. Write the crawl out as an OpenAPI file, then import it | Reuses the importer; loses headers and bodies as they were sent |

## Design
1. **Consent for methods (build first, on its own).** From an imported definition: `GET`, `HEAD` and `OPTIONS`
   always; `POST`, `PUT` and `PATCH` with `--post-forms` or `--test-system`; `DELETE` only with `--test-system`.
   An imported GraphQL `query` is a read although it travels as a `POST`; a `mutation` is a write.
   The scan lists what it held back. Requests a user picked by hand are sent as picked.
2. **Variable path parts.** A target records which path parts are variable: named by the file (`{id}`), or, for a
   crawled call, a number, UUID or long hex run (as page grouping already judges them). Each is an insertion point.
3. **Optional parameters** are included, with a value made from their schema.
4. **One list.** `--browser` and `--import` work together. An endpoint is a method and a path pattern. Each records
   where it came from (file, app, both) and gets the parameters and headers both sources know. A crawled path joins a
   file's pattern when it matches it segment by segment. Sign-in headers given to the scan apply to both.
5. **Behaviour report**, a section of its own, never counted as a security finding:
   - a server error from the unchanged request;
   - a documented endpoint that answers 404 or 405;
   - a status or content type the file does not list;
   - a JSON answer missing a field the file requires at the top level;
   - calls the app makes that the file does not have, and documented endpoints the app never called.

   It uses the unchanged request the scan already sends. Endpoints held back by rule 1 are listed as not checked.

## Constraints
- Every request passes the scope gate. No new dependency.
- The definition is hostile input: the existing size and depth caps apply to everything new.
- API types change, so the OpenAPI description and `web/src/lib/api-types.ts` are regenerated.
- `docs/threat-model.md` states rule 1.

## Proof
- Tests for each rule of the consent table, for path patterns and for matching a crawled path to one.
- A testbed API with a definition: a flaw in a middle path part, one in an optional parameter, an endpoint missing
  from the file, one that answers 500, and safe twins.
- VAmPI and Juice Shop before and after. crAPI is wired into the benchmark as the first task of part 2.

## Build order
Rule 1, then 2 and 3, then 4, then 5: each its own branch.

## Left to the builder
Data structures, report wording, and how the web UI shows the section.
