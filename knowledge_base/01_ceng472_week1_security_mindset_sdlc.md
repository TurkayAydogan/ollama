# CENG472 Week 1 — Security Mindset, Secure SDLC & Foundations (14-Week Program)

**Course:** CENG472 Secure Coding and Information Security Systems  
**Topics:** 14-Week Syllabus, Security Mindset, CIA Triad, Risk Formula, Secure SDLC, Defense in Depth, Least Privilege, Fail-Closed, Secure Defaults, Complete Mediation, Threat Modeling Intro, Secure Code Patterns, Access Control, Cryptography Basics, Privacy by Design, SAST/DAST, Secure Notes API Week 1 Lab  
**Source:** `Secure_Coding_Information_Security_14_Week_Program_Week1_80_Slides_REPAIRED.pptx` (84 Slides)

---

### Slide 1: SECURE CODING AND INFORMATION SECURITY

- 4th Year Undergraduate Course
- 14-Week Program + Week 1 Lecture
- Build secure software. Protect what matters.
- **Secure Development:** Threat Awareness
- **Data Protection:** Resilient Systems
- **80 WEEK-1 SLIDES:** Secure Coding and Information Security

### Slide 2: Course Overview

- Level: 4th Year Undergraduate, Computer Science / Software Engineering
- Format: lecture + applied secure-coding labs + project checkpoints
- Central question: how do we build software that behaves safely under pressure?
- Emphasis: defensive engineering, safe design, security testing, and accountable decisions
- Knowledge
- Core security concepts, risk, threats, vulnerabilities, controls.
- Practice
- Write safer code, review code, test assumptions, handle secrets.
- Judgment
- Prioritize security effort based on assets and impact.
- Impact
- Deliver a small secure application with documented trade-offs.

### Slide 3: 14-Week Course Program

| Week | Topic | Focus |
| --- | --- | --- |
| 1 | Security Mindset and Secure Coding Foundations | CIA, risk, threats, secure SDLC, first secure-code patterns |
| 2 | Threat Modeling and Secure Requirements | Assets, actors, trust boundaries, abuse cases, risk registers |
| 3 | Input Validation and Output Encoding | Allow-lists, canonicalization, injection prevention, encoding contexts |
| 4 | Authentication and Session Security | Passwords, MFA, tokens, sessions, account lifecycle |
| 5 | Authorization and Access Control | Least privilege, RBAC/ABAC, object-level authorization |
| 6 | Data Protection and Cryptography Basics | Hashing, encryption, key management, crypto misuse |
| 7 | Secure Database Access | Parameterized queries, ORM risks, transactions, database least privilege |
| 8 | Web and API Security Essentials | HTTP, cookies, CORS, CSRF, rate limiting, error handling |
| 9 | Secure Client and Mobile Considerations | Local storage, permissions, API keys, platform trust boundaries |
| 10 | Secure Configuration and Secrets | Environment configuration, dependency risk, supply-chain basics |
| 11 | Logging, Monitoring, and Incident Readiness | Useful logs, privacy in logs, detection, response workflows |
| 12 | Secure Testing and Code Review | SAST, DAST, fuzzing concepts, review checklists, test automation |
| 13 | Project Hardening Workshop | Threat model review, security backlog, remediation, presentation prep |
| 14 | Project Presentations and Course Review | Demos, design defense, lessons learned, final assessment |

- Course principle: security is taught as a software-engineering discipline - design choices, implementation habits, verification, documentation, and trade-off reasoning.

### Slide 4: Assessment and Week 1 Roadmap

- Assignments
- 30% - secure coding exercises, reviews, and short reports.
- Midterm
- 25% - concepts, secure design, and applied reasoning.
- Project
- 35% - secure mini application and threat model.
- Final
- 10% - reflection, review, and oral defense elements.
- **Mindset:** Concepts
- **Code:** Review
- **Lab:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.
- Week 1 gives the shared vocabulary for the rest of the course.
- Students learn to reason about assets, threats, vulnerabilities, and controls.
- Coding examples remain defensive and educational, not offensive or exploit-focused.
- The first lab uses toy examples and local-only exercises.
- Week 1 outcome: explain why small coding decisions become security issues and describe practical risk-reduction steps.

## Section: Week 1: Security Mindset (Slide 5)

- From writing code that works to writing code that fails safely.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 6: Learning Outcomes for Week 1

- What students should be able to do after this lecture.
- Distinguish information security, application security, and secure coding.
- Explain the CIA triad and why real systems need additional properties.
- Map assets, actors, trust boundaries, and attack surfaces in a simple system.
- Identify common vulnerability classes at a conceptual level.
- Rewrite small unsafe snippets into safer defensive patterns.
- **A. Vocabulary:** Use precise terms: asset, threat, vulnerability, control, risk.
- **B. Reasoning:** Explain security decisions using assumptions and evidence.
- **C. Practice:** Apply safer defaults in input, data, errors, and secrets.

### Slide 7: Why Secure Coding Matters

- Security defects are often ordinary engineering defects with serious consequences.
- A feature can be functionally correct but unsafe under malicious or unexpected input.
- Attackers look for assumptions: unchecked input, weak identity, exposed secrets, excessive privileges.
- Secure coding lowers the chance that mistakes become exploitable conditions.
- Good security is continuous: design, implementation, testing, deployment, and monitoring.

### Slide 8: Information Security vs. Cybersecurity vs. Secure Coding

- The course connects broad protection goals to implementation-level decisions.
- Information security protects confidentiality, integrity, availability, and related properties.
- Cybersecurity focuses on protecting digital systems and networks from adversarial activity.
- Application security focuses on software behavior and user-facing systems.
- Secure coding is the daily implementation discipline that supports those larger goals.
- **Concept:** Question
- **Example:** InfoSec
- **What must be protected?:** Data and services
- **Cybersecurity:** Where can systems be attacked?
- **Networks and hosts:** AppSec
- **How can software fail?:** APIs and workflows
- **Secure Coding:** How should code be written?
- Validation and safe defaults

### Slide 9: The Security Mindset

- Think like an engineer who expects ambiguity, failure, and abuse.
- Ask what can go wrong, not only what should happen.
- Treat external input as untrusted until validated and normalized.
- Prefer explicit permissions and safe defaults over informal assumptions.
- Make failures understandable to developers but not revealing to attackers.
- Keep evidence: tests, logs, reviews, and documented decisions.
- SECURE
- BY
- DESIGN
- **Question:** Assume
- **Limit:** Verify
- Improve

### Slide 10: Security Is a Quality Attribute

- Security is not a feature added at the end.
- Like performance and reliability, security emerges from many design and coding decisions.
- A small bug can become a large risk when it crosses a trust boundary.
- Measuring security requires both prevention and detection.
- Teams need repeatable practices, not heroic last-minute patching.
- **Design:** Code
- **Review:** Test
- **Monitor:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 11: The CIA Triad

- A compact model for reasoning about protection goals.
- Confidentiality: information is not disclosed to unauthorized parties.
- Integrity: data and behavior are accurate, complete, and unauthorized changes are prevented or detected.
- Availability: systems and data remain usable when needed.
- Trade-offs are common: stronger controls may affect usability, cost, or performance.
- **C. Confidentiality:** Who can see this data?
- **I. Integrity:** Who can change it, and can changes be trusted?
- **A. Availability:** Can legitimate users still access the service?

### Slide 12: Beyond CIA

- Modern systems often need additional security properties.
- Authenticity: identities and messages are what they claim to be.
- Accountability: important actions are attributable and auditable.
- Non-repudiation: a party cannot easily deny a committed action.
- Privacy: collection, processing, retention, and disclosure are appropriate and minimized.
- **ID. Authenticity:** Is this user/service really who it claims?
- **Log:** Accountability
- Can we reconstruct important actions?
- **P. Privacy:** Do we collect and expose only what is needed?

### Slide 13: Assets, Threats, Vulnerabilities, Controls, Risk

- These five terms make security discussions concrete.
- Asset: something valuable that must be protected.
- Threat: a potential cause of harm to an asset.
- Vulnerability: a weakness that may be triggered or abused.
- Control: a measure that reduces likelihood, impact, or exposure.
- Risk: the combination of likelihood, impact, and uncertainty.
- **Concept:** Question
- **Example:** Asset
- **What matters?:** Account data
- **Threat:** What could happen?
- **Unauthorized access:** Vulnerability
- What weakness enables it?
- **Missing check:** Control
- **What reduces risk?:** Authorization test
- **Risk:** How serious is it?
- High impact, likely

### Slide 14: Simple Risk Formula

- Risk is not just technical severity.
- A technically interesting bug may not be high risk if exposure and impact are low.
- A boring configuration mistake may be high risk if it exposes critical data.
- Senior engineers explain assumptions behind likelihood and impact.
- Risk decisions should be documented, reviewed, and revisited.
- **L. Likelihood:** How plausible is exploitation or accidental misuse?
- **I. Impact:** What happens if the event occurs?
- **E. Exposure:** Who can reach the weakness, and how often?

### Slide 15: A Secure Coding Example Mindset

- The same function has security, reliability, and maintenance dimensions.
- Functional question: does the function return the expected result?
- Security question: what if inputs are missing, malformed, huge, hostile, or encoded differently?
- Operational question: what is logged when something fails?
- Maintenance question: will future developers understand the assumptions?
- **Input:** Assumption
- **Validation:** Action
- **Evidence:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

## Section: Secure Software Development Lifecycle (Slide 16)

- Security as a continuous engineering process across the lifecycle.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 17: From SDLC to Secure SDLC

- Security work starts before code and continues after release.
- Requirements define what must be protected and what abuse cases matter.
- Design identifies trust boundaries and selects controls.
- Implementation applies secure coding patterns and safer libraries.
- Verification uses reviews and tests to challenge assumptions.
- Operations monitor behavior and feed lessons back into design.
- SECURE
- BY
- DESIGN
- **Req:** Model
- **Design:** Code
- **Verify:** Run

### Slide 18: Security Requirements

- Vague statements are hard to implement and impossible to test.
- Bad: The system should be secure.
- Better: Password reset tokens expire after 15 minutes and are single-use.
- Better: All sensitive administrative actions require authorization checks and audit logs.
- Good requirements connect asset, actor, condition, control, and evidence.
- **Asset:** What is protected?
- **Condition:** When does the requirement apply?
- **Evidence:** How will we test or verify it?

### Slide 19: Security Acceptance Criteria

- Turn security expectations into testable outcomes.
- Acceptance criteria make secure behavior visible to developers and testers.
- They should include positive cases, negative cases, and failure behavior.
- They should avoid revealing sensitive implementation details to users.
- They should be automated where possible and reviewed when requirements change.
- **Requirement:** Criteria
- **Test:** Evidence
- **i.** Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 20: Secure Design Principles

- Principles guide decisions when exact rules are not enough.
- Least privilege: give only the access needed for the task.
- Defense in depth: avoid relying on a single control.
- Fail secure: errors should not grant access or expose secrets.
- Secure defaults: safe behavior should require less effort than unsafe behavior.
- Complete mediation: check authorization every time sensitive access occurs.
- **LP. Least Privilege:** Minimize what code, users, and services can do.
- **FS. Fail Secure:** Errors should preserve protection boundaries.
- **SD. Secure Defaults:** Make the safe path the easy path.

### Slide 21: Defense in Depth

- Assume some controls will fail.
- Validation may miss a case; authorization should still limit damage.
- Authentication may be compromised; rate limits and monitoring still matter.
- A database account may leak; least privilege reduces blast radius.
- Logs may be noisy; targeted security events improve detection.
- **Validate:** Authorize
- **Limit:** Log
- **Alert:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 22: Principle of Least Privilege

- Reduce the damage that any single mistake can cause.
- Users should access only what their role and context require.
- Processes should run with minimal OS, database, and cloud permissions.
- API tokens should be scoped and rotated.
- Developers should avoid admin credentials in ordinary development and CI jobs.
- **U. User Scope:** Role and object access.
- **S. Service Scope:** Only required API and DB permissions.
- **T. Token Scope:** Short-lived, limited, rotated.

### Slide 23: Fail Secure and Fail Closed

- When a decision cannot be made safely, deny by default.
- Do not grant access because a permission service returns an error.
- Do not skip validation because a parser fails unexpectedly.
- Do not expose stack traces or secrets in error responses.
- Do record enough safe context for developers to diagnose the issue.
- **!:** Unsafe failure
- Error accidentally allows access.
- **✓:** Safe failure
- Error blocks action and logs safely.
- **↔:** Trade-off
- Avoid denial-of-service through careful resilience design.

### Slide 24: Secure Defaults

- Default configurations should protect average users and developers.
- Require authentication unless an endpoint is explicitly public.
- Disable debug mode in production by default.
- Use safe serializers, encoders, and parameterized database APIs.
- Deny network access, file access, or cloud privileges unless required.
- **Default:** Deny
- **Explicit:** Audit
- **i.** Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 25: Complete Mediation

- Authorize each sensitive access, not only the first screen.
- UI hiding is not access control.
- Every API call that reads or changes sensitive data needs server-side checks.
- Object-level access matters: user A should not read user B data by changing an ID.
- Authorization logic should be centralized and tested.
- **UI. UI is not enough:** Client-side controls improve UX but do not enforce security.
- **API:** API check
- Server-side authorization is mandatory.
- **OBJ:** Object check
- Check access to the specific resource.

## Section: Threat Modeling Fundamentals (Slide 26)

- A lightweight way to reason about what can go wrong before code is frozen.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 27: What Is Threat Modeling?

- A structured conversation about assets, design, assumptions, and abuse cases.
- It is not fortune telling; it is disciplined questioning.
- It helps teams discover missing controls early, when changes are cheaper.
- It creates a shared map of trust boundaries and security responsibilities.
- It turns security from vague fear into prioritized engineering work.
- SECURE
- BY
- DESIGN
- **Map:** Question
- **Decide:** Track
- Verify

### Slide 28: Core Threat Modeling Questions

- A simple model often works better than a complicated template.
- What are we building?
- What can go wrong?
- What are we going to do about it?
- Did we do a good job?
- What assumptions should be documented for future maintainers?
- System
- Features, data flows, dependencies.
- Threats
- Abuse cases and failure modes.
- Controls
- Design and implementation responses.

### Slide 29: Assets and Actors

- Start by identifying what matters and who interacts with it.
- Assets may be data, services, reputation, money, accounts, intellectual property, or safety.
- Actors may be users, administrators, services, support staff, background jobs, or attackers.
- Not every actor is malicious; mistakes and misconfiguration are also important.
- Actors cross trust boundaries when they send data or request privileged actions.
- **Concept:** Question
- **Example:** Asset
- **Why valuable?:** Customer record
- **Actor:** Who interacts?
- **User or API client:** Privilege
- **What can they do?:** Read profile
- **Boundary:** Where trust changes?
- Internet to API

### Slide 30: Trust Boundaries

- A trust boundary is where assumptions must change.
- Browser to server is a trust boundary.
- Mobile app to API is a trust boundary.
- Application to database is a trust boundary.
- Microservice to microservice can be a trust boundary.
- Developer workstation to CI/CD pipeline is also a trust boundary.
- **Client:** API
- **Service:** DB
- **Logs:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 31: Attack Surface

- Every reachable input, interface, dependency, and permission creates exposure.
- Endpoints, forms, file uploads, message queues, admin panels, and scheduled jobs are surfaces.
- Configuration files, secrets, CI scripts, and dependency manifests are also security-relevant.
- Reducing attack surface often means removing unused features or narrowing access.
- Document exposure: public, internal, authenticated, privileged, or local-only.
- **IN. Inputs:** Forms, headers, files, messages.
- **API:** Interfaces
- APIs, admin tools, CLI commands.
- **DEP:** Dependencies
- Libraries, services, OS, cloud roles.

### Slide 32: Data Flow Diagrams for Security

- DFDs help teams locate trust boundaries and sensitive flows.
- Show external entities, processes, data stores, and data flows.
- Mark where data enters from untrusted sources.
- Mark where sensitive data is stored, transformed, or sent elsewhere.
- Use diagrams to ask where validation, authorization, encryption, and logging occur.
- **User:** API
- **Logic:** Store
- **Audit:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 33: Abuse Cases

- Ask how a feature could be used in an unintended or harmful way.
- A login form can be used for password guessing.
- A search feature can leak data through overly broad results.
- A file upload feature can accept dangerous content.
- A profile update endpoint can be used to modify another user if authorization is weak.
- **F. Feature:** What does the user need?
- **A. Abuse:** How might it be misused?
- **C. Control:** How do we limit or detect misuse?

### Slide 34: Threat Categories: A Practical View

- This course uses categories as prompts, not as a substitute for analysis.
- **Category:** Question
- **Example Control:** Spoofing
- Can someone pretend to be someone else?
- Strong authentication and token validation
- **Tampering:** Can data or code be changed without detection?
- Integrity checks and authorization
- **Repudiation:** Can actions be denied later?
- Audit logs and traceability
- **Information disclosure:** Can sensitive data leak?
- Access control and minimization
- **Denial of service:** Can service be exhausted?
- Rate limits and resource bounds
- **Elevation of privilege:** Can privileges be increased improperly?
- Least privilege and authorization checks
- **✓:** Takeaway
- Threat categories are prompts for asking better questions about a specific design.

### Slide 35: From Threats to Controls

- Controls should be connected to specific risks, not added randomly.
- Preventive controls reduce likelihood before harm occurs.
- Detective controls reveal suspicious or harmful behavior.
- Corrective controls reduce impact and help recovery.
- Compensating controls reduce risk when ideal controls are not feasible.
- **P. Prevent:** Validation, access control, safe defaults.
- **D. Detect:** Logs, alerts, anomaly detection.
- **R. Recover:** Backups, rotation, incident playbooks.

## Section: Common Vulnerability Classes (Slide 36)

- Recognize patterns without turning the lecture into exploit instructions.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 37: Vulnerability Classes at a Glance

- Common defects usually come from broken assumptions.
- Injection occurs when data is treated as commands or query syntax.
- Broken authentication occurs when identity proof is weak or poorly managed.
- Broken access control occurs when users can act outside allowed privileges.
- Sensitive data exposure occurs when data is stored, logged, or transmitted unsafely.
- Misconfiguration and vulnerable dependencies create risk outside application logic.
- **Concept:** Question
- **Example:** Injection
- **Data becomes code/query:** Parameterized APIs
- **AuthN:** Who are you?
- **MFA and safe sessions:** AuthZ
- **What can you do?:** Object-level checks
- **Data:** What is exposed?
- **Minimize and encrypt:** Config
- What is unsafe by default?
- Hardened deployment

### Slide 38: Injection: The Concept

- Injection is a confusion between data and instructions.
- Database queries, shell commands, templates, LDAP filters, and document formats may all parse input.
- String concatenation often hides the boundary between trusted instructions and untrusted data.
- Parameterized APIs keep instructions and data separate.
- Validation helps, but parameterization is the stronger primary control for query construction.
- **Data:** Boundary
- **Parser:** Action
- **i.** Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 39: Unsafe Pattern: Query Construction

- Toy example used only to illustrate the anti-pattern.
- The code mixes input directly into query text.
- The database parser cannot distinguish trusted syntax from user-controlled text.
- This is an anti-pattern even if a simple demo appears to work.
- Python / SQL anti-pattern
- # Anti-pattern: do not build SQL with string concatenation
- email = request.form["email"]
- query = "SELECT id FROM users WHERE email = '" + email + "'"
- row = db.execute(query).fetchone()
- **i. Instructor note:** Do not use this as a template. The secure replacement is parameterized query APIs.

### Slide 40: Safer Pattern: Parameterized Query

- Keep code and data separate.
- Query structure is fixed by the developer.
- User input is passed as data through the database driver.
- This reduces injection risk and improves readability.
- Python / parameterized query
- email = request.form["email"]
- query = "SELECT id FROM users WHERE email = ?"
- row = db.execute(query, (email,)).fetchone()
- **i. Instructor note:** Parameterization is a primary control. Add validation to enforce business rules, not to replace parameterization.

### Slide 41: Broken Access Control

- The most common secure-coding failure is often missing authorization.
- Authentication proves identity; authorization decides permitted actions.
- Every sensitive operation should check both role/context and object ownership.
- Client-side checks are helpful for user experience but cannot enforce security.
- Centralize authorization logic and test negative cases.
- **ID. Authentication:** Who is making the request?
- **ACL:** Authorization
- Is this action allowed for this object?
- **LOG:** Audit
- Can we explain the decision later?

### Slide 42: Object-Level Authorization

- Access checks must apply to the specific resource.
- Checking that the user is logged in is not enough.
- The code must check whether the user can access this object.
- Design helper functions that are easy to reuse and test.
- Python / authorization pattern
- def get_invoice(current_user, invoice_id):
- invoice = invoices.find_by_id(invoice_id)
- if not can_view_invoice(current_user, invoice):
- raise Forbidden("Access denied")
- return invoice
- **i. Instructor note:** The key idea is complete mediation: sensitive data access goes through an authorization decision.

### Slide 43: Sensitive Data Exposure

- Data can leak through more places than the database.
- Logs, error messages, screenshots, backups, analytics, and caches can expose data.
- Minimize what is collected, stored, transmitted, and displayed.
- Classify data so teams know what needs stronger protection.
- Use encryption appropriately but do not treat it as a substitute for access control.
- **↓:** Minimize
- Collect and retain less.
- **🔒:** Protect
- Encrypt in transit and at rest when appropriate.
- **LOG:** Avoid leaks
- Do not put secrets or sensitive data in logs.

### Slide 44: Authentication Mistakes

- Identity systems fail when details are treated casually.
- Weak password handling, predictable reset tokens, long-lived sessions, and poor error messages are common issues.
- Never store plaintext passwords.
- Use established password hashing functions and libraries.
- Protect account recovery and session lifecycle as carefully as login.
- **PW. Password storage:** Hash with salt using a password-hashing library.
- **S. Sessions:** Expire, rotate, and invalidate safely.
- **R. Recovery:** Short-lived, single-use reset tokens.

### Slide 45: Password Handling: Safer Direction

- Use dedicated password-hashing libraries, not general hash functions.
- Password hashing must be slow and salted.
- Use mature libraries rather than designing your own scheme.
- Verification compares a candidate password against the stored hash.
- Python / password hashing concept
- from passlib.hash import bcrypt
- stored_hash = bcrypt.hash(password)
- if bcrypt.verify(candidate_password, stored_hash):
- login_user(user)
- **i. Instructor note:** This is a conceptual pattern. Library choice and parameters should follow platform guidance and policy.

### Slide 46: Security Misconfiguration

- Configuration is code-adjacent and often risk-critical.
- Debug mode, default credentials, permissive CORS, public storage buckets, and verbose errors are examples.
- Use separate development, test, and production configuration.
- Document secure defaults and automate checks where possible.
- Configuration review belongs in secure code review.
- **Config:** Review
- **Automate:** Deploy
- **Monitor:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 47: Vulnerable Dependencies

- Most applications depend on code the team did not write.
- Dependencies expand functionality but also expand supply-chain risk.
- Pin versions, track updates, remove unused packages, and review risky transitive dependencies.
- Automated scanning helps prioritize known issues, but human judgment is still needed.
- Licensing and maintenance status also affect software risk.
- **SBOM:** Inventory
- Know what you depend on.
- **UP. Update:** Patch deliberately and test.
- **CUT:** Reduce
- Remove unused libraries.

## Section: Secure Coding Fundamentals (Slide 48)

- Practical implementation habits that reduce common risk.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 49: Input Validation

- Validation defines what the application is willing to accept.
- Prefer allow-lists over trying to blacklist every bad case.
- Validate type, length, range, format, and business rules.
- Validate after canonicalization when multiple encodings or formats are possible.
- Reject or safely handle invalid input with useful but non-revealing errors.
- **T. Type:** Expected data type.
- **R. Range:** Minimum, maximum, length.
- **B. Business rule:** What makes sense for the domain?

### Slide 50: Input Validation Example

- Reject impossible values early.
- Validation should happen near trust boundaries.
- Use explicit rules so future developers can understand the contract.
- Keep security messages clear without leaking internals.
- Python / validation at boundary
- def parse_quantity(value):
- try:
- quantity = int(value)
- except ValueError:
- raise BadRequest("Quantity must be a number")
- if quantity < 1 or quantity > 100:
- raise BadRequest("Quantity is outside the allowed range")
- return quantity
- **i. Instructor note:** Validation improves security, reliability, and user feedback when written deliberately.

### Slide 51: Canonicalization

- Different representations can mean the same thing.
- Normalize data before making security decisions when representation matters.
- File paths, URLs, Unicode text, encodings, and case-insensitive identifiers can be tricky.
- Validate the canonical form, not only the raw string.
- Use tested platform libraries for parsing and normalization.
- **Raw input:** Parse
- **Normalize:** Validate
- **Use:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 52: Output Encoding

- Validation asks what can enter; encoding controls how data is interpreted when leaving.
- User-controlled data should be encoded for its output context.
- HTML, JavaScript, URL, SQL, shell, and JSON contexts have different rules.
- Context-specific encoders are safer than manual escaping.
- Framework defaults help, but developers must know when they are bypassing them.
- **CTX:** Context matters
- HTML is not JavaScript is not SQL.
- **OUT:** Encode late
- Encode for the output destination.
- **LIB:** Avoid manual escaping
- Use framework/library helpers.

### Slide 53: Safe Error Handling

- Errors should help defenders, not attackers.
- Public responses should be clear, limited, and consistent.
- Internal logs should contain safe diagnostic context.
- Do not expose stack traces, credentials, tokens, connection strings, or internal paths.
- Error handling should preserve secure state and not skip authorization or validation.
- **UX. User response:** Simple and non-revealing.
- **LOG:** Developer log
- Detailed enough, but sanitized.
- **STOP:** Secure state
- Do not continue unsafely after failure.

### Slide 54: Error Handling Pattern

- Separate user-facing messages from internal diagnostics.
- Catch expected errors at boundaries.
- Log sanitized details for investigation.
- Return a consistent response without leaking internals.
- Python / safe error response
- try:
- order = create_order(request.json)
- except ValidationError as err:
- logger.info("order_validation_failed", extra={"reason": err.code})
- return {"error": "Invalid order request"}, 400
- **i. Instructor note:** The log records a safe reason code, not raw sensitive request data.

### Slide 55: Secure Logging

- Logs are evidence, but logs can also become a liability.
- Log security-relevant events: authentication, authorization failures, configuration changes, privileged actions.
- Do not log passwords, tokens, session IDs, full payment data, or unnecessary personal data.
- Use structured logs where possible.
- Make logs useful for detection and incident response.
- **E. Log events:** Security decisions and important changes.
- **NO. Do not log:** Secrets and unnecessary personal data.
- **{}:** Structure
- Consistent fields aid investigation.

### Slide 56: Secrets Management

- Secrets are not configuration comments.
- Do not commit API keys, passwords, tokens, private keys, or signing secrets to source control.
- Use environment variables, secret managers, or platform-provided secure storage.
- Rotate secrets when exposure is suspected.
- Use separate secrets per environment and least-privilege scopes.
- **Create:** Store
- **Use:** Rotate
- **Revoke:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 57: Secrets: Safer Configuration Direction

- Read secrets from controlled runtime configuration.
- Keep secrets out of source code.
- Validate that required configuration exists at startup.
- Fail early if a required secret is missing.
- Python / environment configuration
- import os
- API_TOKEN = os.environ.get("PAYMENT_API_TOKEN")
- if not API_TOKEN:
- raise RuntimeError("Required secret is not configured")
- **i. Instructor note:** This pattern avoids hard-coding secrets. Production systems should use the organization secret-management platform.

### Slide 58: Dependency Hygiene

- Secure coding includes choosing and maintaining libraries.
- Prefer actively maintained libraries with clear documentation and security practices.
- Remove unused dependencies and development tools from production images.
- Use lockfiles to make builds reproducible.
- Review updates and test them before release.
- **S. Select:** Maintainership and fit.
- **P. Pin:** Reproducible versions.
- **R. Review:** Security, license, and behavior changes.

### Slide 59: Safe Defaults in Code

- APIs and helper functions should make misuse harder.
- Design wrapper functions that apply validation and authorization consistently.
- Use typed or structured inputs when possible.
- Make dangerous operations explicit and visible in code review.
- Prefer libraries with secure defaults over highly flexible but unsafe primitives.
- SECURE
- BY
- DESIGN
- **Default:** Constrain
- **Name:** Review
- Test

## Section: Information Security Concepts for Developers (Slide 60)

- Security controls only make sense when developers understand the goal they support.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 61: Identification, Authentication, Authorization

- Three related but distinct ideas.
- Identification: a user or service claims an identity.
- Authentication: the system verifies that claim.
- Authorization: the system decides what that identity may do.
- Audit: the system records important actions and decisions.
- **Identify:** Authenticate
- **Authorize:** Audit
- **i.** Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 62: Access Control Models

- Choose a model that fits the domain and can be tested.
- RBAC assigns permissions through roles such as student, instructor, admin.
- ABAC uses attributes such as ownership, department, time, or device state.
- ACLs list who can access a specific object.
- Real systems often combine models; complexity must be documented and tested.
- **Concept:** Question
- **Example:** RBAC
- **Role-based:** Course admin
- **ABAC:** Attribute-based
- **Owner and status:** ACL
- **Object list:** Shared document
- **Policy:** Central rule
- Decision service

### Slide 63: Cryptography: What Developers Need First

- Use cryptography correctly by understanding its purpose and limits.
- Encryption protects confidentiality of data in transit or at rest.
- Hashing provides fixed-length fingerprints; password hashing is a specialized case.
- MACs and signatures support integrity and authenticity.
- Key management is often the hardest part; never invent your own crypto scheme.
- **ENC:** Encrypt
- Confidentiality with keys.
- **HASH:** Hash
- Integrity fingerprint; not secrecy.
- **AUTH:** Sign/MAC
- Authenticity and integrity.

### Slide 64: Data Classification

- Not all data requires the same controls, but all data needs deliberate handling.
- Classify data by sensitivity, legal obligations, business impact, and operational need.
- Apply access controls, retention rules, encryption, and logging according to classification.
- Minimize data collected and retained.
- Developers should know where sensitive data flows in the application.
- **P. Public:** Intended for broad release.
- **I. Internal:** Operational or business information.
- **R. Restricted:** Personal, financial, secrets, keys.

### Slide 65: Privacy by Design

- Privacy is not only a legal review; it influences architecture and code.
- Collect the minimum data required for a clear purpose.
- Limit retention and access.
- Avoid unnecessary exposure in logs, analytics, support tools, and exports.
- Design deletion, correction, and consent-related workflows deliberately.
- SECURE
- BY
- DESIGN
- **Purpose:** Minimize
- **Protect:** Retain
- Delete

### Slide 66: Security Controls: Administrative, Technical, Physical

- Developers mostly implement technical controls, but systems rely on all three.
- Administrative controls include policies, training, reviews, and approval processes.
- Technical controls include authentication, authorization, encryption, logging, and scanning.
- Physical controls include device, facility, and hardware protection.
- Effective security combines controls and verifies that they work together.
- **Concept:** Question
- **Example:** Admin
- **Process and people:** Code review policy
- **Technical:** Software and systems
- **Authorization check:** Physical
- **Facilities/devices:** Locked server room
- **Evidence:** Proof controls operate
- Audit trail

### Slide 67: Secure Design Trade-offs

- Good security engineering weighs risk, usability, cost, and maintainability.
- Too little security creates avoidable risk.
- Too much friction may push users into unsafe workarounds.
- Complex controls may be hard to implement correctly.
- Security decisions should state assumptions and be reviewed when context changes.
- **R. Risk:** What could happen and how serious is it?
- **U. Usability:** Will users follow the intended path?
- **M. Maintainability:** Can developers keep it correct?

## Section: Developer Tooling and Verification (Slide 68)

- Security improves when practices are repeatable and evidence-based.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 69: Security Code Review

- A review asks whether assumptions are explicit and controls are present.
- Review trust boundaries, input handling, authorization, secrets, errors, logging, and dependencies.
- Look for missing negative tests, not only happy-path correctness.
- Use checklists to reduce reviewer fatigue.
- Write comments as risk explanations and actionable recommendations.
- **B. Boundary:** Where does untrusted data enter?
- **D. Decision:** Where is access granted or denied?
- **E. Evidence:** What test or log proves behavior?

### Slide 70: Static Analysis Concepts

- Static tools inspect code without running it.
- They can catch patterns such as hard-coded secrets, unsafe APIs, missing checks, and dependency issues.
- They produce false positives and false negatives.
- The goal is not zero warnings; the goal is disciplined triage and continuous improvement.
- Static analysis is strongest when combined with review and tests.
- **Scan:** Triage
- **Fix:** Suppress
- **Learn:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 71: Dynamic Testing Concepts

- Dynamic testing observes behavior while code runs.
- Unit tests verify individual security rules.
- Integration tests verify that components enforce contracts across boundaries.
- DAST-style testing exercises running applications from the outside.
- Fuzzing feeds unexpected inputs to discover crashes or validation gaps.
- **U. Unit:** Small rule, fast feedback.
- **I. Integration:** Boundary behavior.
- **F. Fuzz:** Unexpected input exploration.

### Slide 72: Security Test Example

- Negative tests prove that unsafe actions are blocked.
- A security test should verify denied behavior, not only successful behavior.
- Test names should explain the risk being controlled.
- Tests become living documentation for future maintainers.
- Python / authorization test
- def test_user_cannot_read_another_users_invoice(client, alice, bob_invoice):
- response = client.get(f"/invoices/{bob_invoice.id}", user=alice)
- assert response.status_code == 403
- **i. Instructor note:** The test documents the object-level authorization rule in executable form.

### Slide 73: Threat Modeling Artifacts

- Good artifacts are lightweight but useful.
- A simple diagram shows components, data stores, external actors, and trust boundaries.
- A risk register records threats, impact, controls, owner, and status.
- Security requirements and tests connect design to implementation.
- Decision records explain why a control was accepted, deferred, or rejected.
- **D. Diagram:** Shared picture of the system.
- **R. Risk register:** What needs follow-up?
- **T. Tests:** Executable security expectations.

### Slide 74: Security Documentation for Developers

- Documentation should help people make safer changes.
- Document assumptions, threat model decisions, sensitive data flows, and operational requirements.
- Document how to rotate secrets, recover from compromise, and interpret security logs.
- Keep documentation near the code when possible.
- Outdated documentation is itself a risk.
- **Assume:** Decide
- **Implement:** Verify
- **Update:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 75: Secure Development Environments

- Developer machines and build pipelines are part of the security boundary.
- Use separate credentials for development, test, and production.
- Protect package registries, CI variables, and signing keys.
- Do not use production data in local environments unless policy explicitly allows and controls are in place.
- Reproducible builds and reviewable infrastructure reduce hidden risk.
- **DEV:** Dev
- Local tools and test data.
- **CI. CI:** Build secrets and dependencies.
- **PROD:** Prod
- Least access and monitored changes.

## Section: Hands-on Week 1 Lab Preview (Slide 76)

- A defensive mini-lab that practices reasoning, not exploitation.
- Senior-level focus: secure engineering decisions, not just security vocabulary.

### Slide 77: Lab Theme: Secure Notes API

- Students review a small toy notes application.
- The lab uses local toy code and synthetic data only.
- Students map assets, actors, trust boundaries, and assumptions.
- Students identify unsafe patterns and propose safer replacements.
- Students write two negative tests that prove unsafe behavior is blocked.

### Slide 78: Lab Safety Boundaries

- Security learning must stay responsible and controlled.
- Use only the provided local toy application and synthetic examples.
- Do not test against real third-party systems or classmates accounts.
- Do not collect, share, or store real credentials or personal data.
- Focus on defensive reasoning, code improvement, and documentation.
- **✓:** Local only
- Work inside the provided sandbox.
- **DATA:** Synthetic data
- No real credentials or personal data.
- **DOC:** Defensive output
- Recommendations, tests, and safer code.

### Slide 79: Lab Part 1: Asset Inventory

- Make protection goals visible before touching code.
- List data assets: notes, user IDs, session identifiers, logs.
- List service assets: API availability, application integrity, deployment configuration.
- Classify assets by confidentiality, integrity, and availability impact.
- Identify which assets need audit evidence.
- **D. Data:** Notes, profiles, session metadata.
- **S. Service:** Availability and integrity.
- **E. Evidence:** Logs and tests.

### Slide 80: Lab Part 2: Trust Boundaries

- Draw where assumptions change.
- Mark the browser or client as untrusted.
- Mark the API boundary where validation and authentication occur.
- Mark database access and log writing as sensitive internal operations.
- Mark external libraries and configuration as dependencies.
- **Client:** API
- **Service:** DB
- **Logs:** i
- Engineering meaning
- Security work turns vague fear into concrete decisions: which assets matter, which abuse cases are plausible, which controls are testable, and which risks remain accepted.

### Slide 81: Lab Part 3: Secure-Code Review Prompts

- Use prompts to find missing decisions.
- Where does untrusted input enter?
- Which fields require validation and normalization?
- Where is authorization checked for each note?
- Can any error reveal internal details?
- What events should be logged without exposing note content?
- **IN. Input:** Validate and normalize.
- **ACL:** Access
- Check user and object.
- **LOG:** Errors/logs
- Inform safely and log usefully.

### Slide 82: Lab Pattern: Validation Function

- Students will improve and test a small boundary function.
- Keep validation rules explicit.
- Return consistent errors for invalid input.
- Test both accepted and rejected cases.
- Python / lab validation function
- def validate_note_title(title):
- if not isinstance(title, str):
- raise ValidationError("title_type")
- cleaned = title.strip()
- if len(cleaned) < 1 or len(cleaned) > 80:
- raise ValidationError("title_length")
- return cleaned
- **i. Instructor note:** The example uses safe reason codes internally while keeping user-facing messages simple.

### Slide 83: Lab Deliverable

- A small but complete security engineering artifact.
- One-page asset and trust-boundary summary.
- Three identified risks with proposed controls.
- Two improved code snippets or pseudocode replacements.
- Two negative tests that verify a security rule.
- A short reflection on trade-offs and remaining risks.
- Map
- Assets and boundaries.
- Fix
- Safer code or pseudocode.
- Verify
- Negative tests.

## Section: End of Week 1 (Slide 84)

- Next week: threat modeling and secure requirements in more depth.
- Senior-level focus: secure engineering decisions, not just security vocabulary.
