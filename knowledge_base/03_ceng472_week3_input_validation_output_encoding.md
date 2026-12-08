# CENG472 Week 3 — Input Validation and Output Encoding

**Course:** CENG472 Secure Coding and Information Security Systems  
**Topics:** Input Handling Pipeline, Syntactic vs Semantic Validation, Server vs Client Validation, Allow-lists vs Deny-lists, Type Confusion, Boundary Values, Canonicalization & Double Decoding, Unicode Normalization, Length & Resource Budgets, Regex & ReDoS, JSON Schema, Mass Assignment, SQL Parameterization, Command/Interpreter Boundaries, Path Traversal, File Upload Security, Output Encoding, XSS (HTML, Attribute, URL, JS/CSS, DOM, Stored), Rich Text Sanitization, Content Security Policy (CSP), Lab 3  
**Source:** `Secure_Coding_Weeks_2_3.pptx` (Slides 41–80)

---

## Section: Week 3: Input and Output (Slide 41)

- Input Validation and Output Encoding
- 4th Year Undergraduate Course

### Slide 42: Learning Outcomes for Week 3

- Boundary handling must preserve meaning without granting authority.
- Define syntactic and semantic validation rules.
- Apply a deliberate decoding and normalization policy.
- Separate validation, parameterization, and output encoding.
- Test rejected inputs and safe rendering behavior.
- **Validate:** Type and domain
- **Encode:** Output context
- **Verify:** Boundary and rendering tests

### Slide 43: Week 2 to Week 3

- Threat-model decisions now become boundary contracts.
- A request body crosses the client-to-API boundary.
- Validation constrains data before business operations.
- Authorization still decides whether the operation is permitted.
- Encoding applies when data enters an output interpreter.
- **Threat:** Unexpected input
- **Contract:** Explicit field rules
- **Evidence:** Rejected and rendered cases

### Slide 44: The Input Handling Pipeline

- Each transformation needs a defined purpose.
- Apply request-size and parser limits before expensive work.
- Parse with the expected format and reject malformed input.
- Normalize only where the domain requires it, then validate.
- Authorize and use safe APIs before producing encoded output.
- **Parse:** Bounded structured data
- **Validate:** Domain constraints
- **Use:** Policy and safe sinks

### Slide 45: Syntactic Validation

- Syntax defines the allowed representation.
- Check actual types rather than relying on coercion.
- Require an explicit structure for objects and arrays.
- Bound string length, list count, and nesting depth.
- Reject unsupported enum values and malformed identifiers.
- **Type:** String versus number
- **Shape:** Required and allowed fields
- **Bounds:** Length and collection size

### Slide 46: Semantic Validation

- A well-formed value can still violate the domain.
- An end date must not precede its start date.
- A quantity must fit the stock and transaction rules.
- An export scope must obey the product's limits.
- Ownership and access remain separate authorization decisions.
- **Syntax:** Valid date values
- **Meaning:** Start precedes end
- **Authority:** Caller may perform export

### Slide 47: Server and Client Validation

- The server enforces the authoritative contract.
- Client checks improve feedback and reduce accidental errors.
- A caller can bypass the interface and send a raw request.
- Apply server rules to every supported entry point.
- Keep error codes consistent across web and mobile clients.
- **Client:** Usability and feedback
- **Server:** Security enforcement
- **Tests:** Direct requests bypassing UI

### Slide 48: Allow-lists and Deny-lists

- Positive contracts are easier to reason about.
- An enum can accept only draft, private, or shared.
- An identifier can use a narrowly defined grammar.
- Blocking a few suspicious characters misses alternate forms.
- Free-form human text needs a policy suited to its purpose.
- **Enum:** Known business values
- **ID. Defined grammar:** Text
- Unicode-aware domain rules

### Slide 49: Type Confusion and Coercion

- Automatic conversion can change the caller's meaning.
- Reject booleans where a true integer is required.
- Decide whether numeric strings are accepted or rejected.
- Distinguish missing, null, empty, and zero values.
- Use consistent parsing behavior across services.
- Python / strict integer domain
- def validate_quantity(value):
- # bool is an int subclass in Python.
- if type(value) is not int:
- raise ValueError("quantity_type")
- if not 1 <= value <= 100:
- raise ValueError("quantity_range")
- return value
- **i. Implementation note:** The 1–100 range is a teaching contract. Product rules determine real limits.

### Slide 50: Boundary Values

- Security tests concentrate on edges and resource limits.
- Test minimum and maximum accepted values.
- Test one value outside each permitted limit.
- Test empty values, wrong types, and oversized collections.
- Verify that rejection causes no partial write.
- **Lower:** Minimum and one below
- **Upper:** Maximum and one above
- **Atomicity:** No mutation on rejection

### Slide 51: Canonicalization and Decoding

- Equivalent representations need an explicit interpretation.
- Use the framework's documented request parsing behavior.
- Decode each representation layer at its designated boundary.
- Validate the representation used by the downstream operation.
- Avoid repeated decoding that changes already validated data.
- **Layer:** Transport or application
- **Policy:** One defined interpretation
- **Test:** Ambiguous encodings are rejected

### Slide 52: Unicode and Normalization

- Human text and security identifiers need different policies.
- Choose normalization according to the field's semantics.
- NFC can unify canonically equivalent text when appropriate.
- Normalization does not remove confusable characters.
- Do not silently trim or normalize passwords as ordinary labels.
- **Text:** Preserve intended language
- **Identifier:** Explicit comparison policy
- **Password:** Preserve exact submitted value

### Slide 53: Length and Resource Budgets

- Character count and byte count answer different questions.
- A short Unicode string can occupy more UTF-8 bytes.
- Bound incoming bytes before parsing where supported.
- Define character limits for product behavior.
- Bound expensive transforms, regex work, and nested structures.
- **Bytes:** Transport budget
- **Characters:** Product length rule
- **Work:** CPU and memory budget

### Slide 54: Regular Expression Validation

- Regex works best for small, well-defined grammars.
- Use whole-string matching for fixed identifier formats.
- Apply length limits before evaluating patterns.
- Avoid ambiguous nested repetition on untrusted input.
- Use a parser for formats with complex structure.
- Python / bounded identifier grammar
- import re
- SLUG = re.compile(r"[a-z0-9-]{1,40}")
- def validate_slug(value):
- if not isinstance(value, str):
- raise ValueError("slug_type")
- if SLUG.fullmatch(value) is None:
- raise ValueError("slug_format")
- return value
- **i. Implementation note:** This grammar is for a restricted identifier. It is unsuitable as a general human-name validation rule.

### Slide 55: Structured JSON Contracts

- Schema rules make accepted fields explicit.
- Declare required properties and expected types.
- Choose and document how unknown properties behave.
- Bound strings, arrays, and nested objects.
- Add business rules that schemas cannot express alone.
- **Shape:** Known properties
- **Bounds:** Sizes and ranges
- **Meaning:** Cross-field checks

### Slide 56: Mass Assignment

- Payload fields must not directly define privileged state.
- An update schema should allow only editable fields.
- Assign owner and tenant from trusted server context.
- Reject or ignore unsupported fields consistently.
- Test requests containing role, owner_id, and is_admin.
- **Client:** Editable title and body
- **Server:** Owner and tenant
- **Evidence:** Privileged fields cannot change

### Slide 57: Validation Error Design

- Errors should help callers repair a request safely.
- Use stable field paths and reason codes.
- Avoid echoing secrets or full untrusted values.
- Return the documented status for invalid input.
- Keep internal traces in restricted diagnostic channels.
- **Field:** title
- **Reason:** length_out_of_range
- **Response:** No stack trace or secret

### Slide 58: Validation, Encoding, Sanitization

- Each mechanism solves a different problem.
- Validation decides whether data fits the domain.
- Encoding represents data safely for a specific output context.
- Sanitization removes disallowed markup from supported rich text.
- None of these replaces object authorization.
- **Validation:** Is the value permitted?
- **Encoding:** How is it represented?
- **Sanitization:** Which markup may remain?

### Slide 59: SQL Parameterization

- Query data must remain separate from query structure.
- Use the database driver's parameter binding.
- Do not build SQL by concatenating user values.
- Allow-list dynamic column names through server-owned mappings.
- Use a database identity with minimal privileges.
- Python / sqlite3 parameter binding
- def list_owned_notes(conn, user_id):
- return conn.execute(
- "SELECT id, title FROM notes "
- "WHERE owner_id = ? "
- "ORDER BY created_at DESC LIMIT ?",
- (user_id, 50),
- ).fetchall()
- **i.** Implementation note
- The ? placeholders belong to sqlite3. Other drivers use their own binding syntax. user_id comes from trusted identity context.

### Slide 60: Command and Interpreter Boundaries

- Safe APIs reduce accidental interpretation.
- Prefer a library function over launching a shell.
- When execution is necessary, use a fixed executable and arguments.
- Disabling the shell does not prevent dangerous tool options.
- Validate semantic arguments and restrict process privileges.
- **API:** Avoid unnecessary interpreters
- **Arguments:** Known allowed values
- **Runtime:** Least privilege and timeout

### Slide 61: Path and File Name Handling

- A user label should not determine a storage path.
- Prefer opaque server-generated storage identifiers.
- Resolve paths against an intended base and check containment.
- Account for symlinks, race conditions, and platform behavior.
- Enforce download authorization independently of path checks.
- **Name:** Display label only
- **Storage:** Server-generated key
- **Access:** Policy at read and write

### Slide 62: File Upload Validation

- An upload combines parsing, storage, and delivery risks.
- Bound file size and restrict supported formats.
- Treat extension and claimed MIME type as untrusted hints.
- Inspect or re-encode content using appropriate libraries.
- Store outside executable locations and authorize retrieval.
- **Accept:** Supported formats only
- **Inspect:** Actual content
- **Serve:** Safe headers and access policy

### Slide 63: Output Encoding and XSS

- A browser interpreter must receive user content as data.
- An HTML text node and a URL use different rules.
- Keep framework auto-escaping enabled.
- Avoid placing untrusted data in executable contexts.
- Review stored content whenever it is rendered later.
- **Source:** Request or stored record
- **Context:** HTML, attribute, or URL
- **Sink:** Rendering API

### Slide 64: HTML Text Context

- A text node should display markup characters literally.
- Use an auto-escaping template engine for plain text.
- Use textContent when creating DOM text.
- Avoid marking user text as trusted HTML.
- Test the final DOM and visible text, not just a helper.
- **Input:** <b>study</b>
- **Display:** Literal markup characters
- **Mechanism:** Template escape or textContent

### Slide 65: HTML Attribute Context

- Attribute names and values have different trust rules.
- Keep the attribute name fixed in the template.
- Use quoted values and framework attribute escaping.
- Avoid event-handler attributes for user data.
- Apply URL policy as well when the attribute contains a URL.
- **Name:** Fixed safe attribute
- **Value:** Quoted and escaped
- **URL:** Additional scheme and host rules

### Slide 66: URL Context and Scheme Rules

- Escaping a URL does not establish that it is allowed.
- Parse URLs with a mature URL library.
- Allow only schemes and destinations required by the feature.
- Encode query parameter values with URL utilities.
- Then apply attribute escaping when embedding the URL in HTML.
- JavaScript / same-origin help link
- function helpLink(raw) {
- const url = new URL(raw, location.origin);
- if (url.protocol !== "https:" ||
- url.origin !== location.origin) {
- throw new Error("link_destination");
- const a = document.createElement("a");
- a.href = url.href;
- a.textContent = "Help";
- return a;
- **i.** Implementation note
- This deliberately narrow HTTPS same-origin policy is an example. An outbound-link feature needs its own destination policy.

### Slide 67: JavaScript and CSS Contexts

- Executable contexts need tighter design choices.
- Prefer data transport through JSON and DOM APIs.
- Avoid interpolating untrusted values into inline scripts.
- Use fixed CSS property names and validated values.
- Do not assume HTML escaping makes JavaScript safe.
- **JavaScript:** Avoid string-built code
- **CSS:** Restricted value domain
- **Design:** Separate content from execution

### Slide 68: Safe DOM Updates

- DOM APIs differ in whether they interpret markup.
- textContent inserts a value as plain text.
- innerHTML parses a value as HTML.
- Use element creation for structured UI components.
- Review framework escape hatches and third-party widgets.
- JavaScript / plain-text DOM rendering
- const heading = document.createElement("h2");
- heading.textContent = note.title;
- const body = document.createElement("p");
- body.textContent = note.body;
- container.replaceChildren(heading, body);
- **i. Implementation note:** This view supports plain text. Line-break display can use CSS white-space without parsing user HTML.

### Slide 69: Rich Text Sanitization

- Intended HTML requires a dedicated, maintained sanitizer.
- Define allowed tags, attributes, and URL policies.
- Use a mature sanitizer rather than a handwritten regex.
- Keep the library updated and test supported markup.
- Avoid modifying sanitized HTML in ways that reintroduce hazards.
- **Policy:** Permitted formatting
- **Library:** Maintained HTML sanitizer
- **Test:** Formatting plus unsafe-content removal

### Slide 70: Stored and DOM-Based XSS

- The source may be distant from the rendering defect.
- Stored text may reach admin tools and email previews.
- A client route or URL fragment may reach a DOM sink.
- A trusted database does not make text safe for HTML.
- Trace content from source through every rendering context.
- **Stored:** Saved note content
- **DOM:** Client-controlled state
- **Boundary:** Data becomes markup

### Slide 71: Encoding Ownership and Double Encoding

- The rendering layer should own context-specific encoding.
- Store domain data in its intended application form.
- Encode at the final output boundary.
- Avoid escaping every value before database storage.
- Test ampersands, quotes, and non-ASCII round trips.
- **Store:** Domain representation
- **Render:** Context-specific encoder
- **Regression:** Correct display after edits

### Slide 72: Defense in Depth with CSP

- Browser policy supplements correct output handling.
- A restrictive policy can reduce some script execution paths.
- CSP does not correct an unsafe DOM sink.
- Deploy policy deliberately and observe compatibility reports.
- Treat encoding and safe rendering as primary code controls.
- **Primary:** Safe rendering APIs
- **Additional:** Content Security Policy
- **Evidence:** Policy and application tests

### Slide 73: Week 3 Test Strategy

- Tests should cover both rejection and safe interpretation.
- Unit tests check the boundary contract and limits.
- API tests verify errors and absence of partial updates.
- Browser tests verify rendered text and DOM behavior.
- Regression tests cover each fixed defect and output context.
- **Unit:** Type and length
- **API:** No write on failure
- **Browser:** Text stays text

### Slide 74: Lab 3: Boundary Contract

- The local notes API receives an explicit validation policy.
- Define title and body types with bounded lengths.
- Choose behavior for null, whitespace, and unknown fields.
- Assign owner_id only from the authenticated context.
- Document error codes and maximum request size.
- Python / note title boundary
- import unicodedata
- def validate_title(value):
- if not isinstance(value, str):
- raise ValueError("title_type")
- title = unicodedata.normalize("NFC", value)
- if not title.strip():
- raise ValueError("title_blank")
- if len(title) > 80:
- raise ValueError("title_length")
- return title
- **i.** Implementation note
- This lab preserves surrounding whitespace but rejects an all-whitespace title. The request body also needs an upstream byte limit.

### Slide 75: Lab 3: Safe Rendering

- The note view should preserve text without executing markup.
- Render title and body using text-safe APIs.
- Build links using a parsed URL and an allowed scheme.
- Keep rich HTML outside this plain-text lab scope.
- Verify the result with synthetic text and browser assertions.
- **Text:** Literal character display
- **Link:** Validated destination
- **Review:** No untrusted innerHTML

### Slide 76: Lab 3: Test Matrix

- A small matrix makes edge cases visible.
- Accepted: ordinary text and documented boundary lengths.
- Rejected: wrong types, empty titles, oversized requests.
- Policy: privileged fields never change ownership.
- Rendering: angle brackets and quotes remain literal text.
- Python / pytest boundary tests
- import pytest
- @pytest.mark.parametrize("value", [None, 3, "", " ",
- "a" * 81])
- def test_invalid_title(value):
- with pytest.raises(ValueError):
- validate_title(value)
- def test_title_upper_boundary():
- assert validate_title("a" * 80) == "a" * 80
- **i. Implementation note:** Also test multilingual text, canonical equivalents, API no-write behavior, and safe rendering in a browser.

### Slide 77: Lab 3: Peer Review

- Reviewers connect a risky sink to a concrete correction.
- Locate every externally influenced input field.
- Identify the corresponding rule and rejection test.
- Locate every output sink that uses note content.
- Explain whether encoding, sanitization, or a safe API applies.
- **Source:** Where data enters
- **Rule:** Which contract applies
- **Sink:** How data is interpreted

### Slide 78: Lab 3: Submission and Rubric

- A good submission includes code and observable evidence.
- Submit the boundary contract and revised implementation.
- Attach unit, API, and browser test results.
- Explain two rejected cases and one safe-rendering case.
- Record remaining limits such as unsupported rich text.
- **Contract:** Clear and consistent rules
- **Implementation:** Safe APIs and policy
- **Evidence:** Reproducible checks

### Slide 79: Week 3 Knowledge Check

- Apply the distinction between data and authority.
- Why does input validation not prevent every SQL injection?
- Why can escaped text still be unsafe in a URL?
- What changes when plain text becomes supported rich HTML?
- Why does a worker need to validate its own message contract?
- **SQL:** Parameterization separates structure
- **URL:** Scheme policy still matters
- **HTML:** Dedicated sanitization policy

### Slide 80: Weeks 2–3 Summary and Next Steps

- Design reasoning and boundary code support each other.
- Threat models identify sensitive flows and failure scenarios.
- Requirements define the protection behavior to implement.
- Validation and safe output handling preserve data contracts.
- Next week focuses on authentication and session security.
- **Week 2:** Threat-to-test traceability
- **Week 3:** Input and output contracts
- **Week 4:** Identity and session lifecycle

## Course Slide References

- https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
- https://docs.python.org/3/library/sqlite3.html
