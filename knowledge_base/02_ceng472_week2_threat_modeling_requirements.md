# CENG472 Week 2 — Threat Modeling and Secure Requirements

**Course:** CENG472 Secure Coding and Information Security Systems  
**Topics:** Four Modeling Questions, Scope & Assumptions, Secure Notes API Case Study, Asset Inventory, Actors & Attack Surface, Data Flow Diagrams (DFD), Trust Boundaries, STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege), Abuse Cases, Attack Trees, Business Logic Threats, Risk Scoring & Risk Register, Security Requirements, Traceability, Control Selection, Lab 2  
**Source:** `Secure_Coding_Weeks_2_3.pptx` (Slides 1–40)

---

## Section: Week 2: Threat Modeling (Slide 1)

- Threat Modeling and Secure Requirements
- 4th Year Undergraduate Course

### Slide 2: Learning Outcomes for Week 2

- A threat model connects system design to verifiable controls.
- Describe assets and actors within an explicit scope.
- Draw data flows and mark changes in trust.
- Write concrete abuse cases and prioritize risks.
- Convert threats into requirements and negative tests.
- **Model:** Components and boundaries
- **Decide:** Risks and controls
- **Verify:** Requirements and tests

### Slide 3: Week 1 to Week 2

- The shared vocabulary now becomes an engineering artifact.
- An asset inventory explains what needs protection.
- A system model explains where data moves.
- Threat scenarios explain how protection can fail.
- A requirement states the behavior that must hold.
- **Asset:** Private notes
- **Threat:** Cross-user disclosure
- **Evidence:** Access-denial test

### Slide 4: The Four Modeling Questions

- A useful review answers a small set of concrete questions.
- What are we building and which parts are in scope?
- What could go wrong at each boundary?
- What controls will reduce the relevant risks?
- How will we check that the model and controls are adequate?
- **System:** Architecture and assumptions
- **Threats:** Scenarios and impact
- **Review:** Coverage and evidence

### Slide 5: Scope and Assumptions

- A bounded model is easier to review and maintain.
- Define the feature, deployment, users, and data included.
- List excluded components and explain each exclusion.
- Record assumptions about identity, network, and operators.
- Assign an owner to uncertain assumptions.
- **Scope:** Notes CRUD and sharing
- **Excluded:** Payment processing
- **Assumption:** Identity provider validates users

### Slide 6: Case Study: Secure Notes API

- One small system supports the examples in both weeks.
- Students create, read, edit, and delete private notes.
- A browser calls an API backed by a relational database.
- An export worker reads notes and writes a download file.
- Logs record security events without storing note bodies.
- **Client:** Untrusted browser
- **API:** Policy enforcement
- **Worker:** Privileged background job

### Slide 7: Asset Inventory

- Assets include service behavior as well as stored data.
- Private note content needs confidentiality.
- Ownership and sharing metadata need integrity.
- The API and export queue need availability.
- Audit events need integrity and appropriate retention.
- **Content:** Private text
- **Metadata:** Owner and sharing
- **Service:** API and export capacity

### Slide 8: Security Objectives

- Protection goals depend on the asset and workflow.
- Only permitted users may read a private note.
- An edit must preserve ownership and tenant isolation.
- A large export must not exhaust shared worker capacity.
- Security events must support investigation without leaking text.
- **Confidentiality:** Limit readers
- **Integrity:** Protect ownership
- **Availability:** Bound export work

### Slide 9: Actors and Capabilities

- Model what an actor can actually access or influence.
- Anonymous visitors can reach public endpoints.
- An authenticated student controls their own request data.
- A support operator may have limited administrative tools.
- A compromised worker may access its assigned storage.
- **Anonymous:** Public interface
- **Student:** Own credentials
- **Operator:** Scoped administrative access

### Slide 10: Entry Points and Attack Surface

- Every externally influenced channel deserves attention.
- Include headers, cookies, query parameters, and request bodies.
- Include imports, uploads, queue messages, and webhooks.
- Consider administrative endpoints and recovery workflows.
- Record whether each entry requires identity and rate limits.
- **HTTP:** Requests and headers
- **Async:** Queues and webhooks
- **Admin:** Support and recovery

### Slide 11: Data Flow Diagram Elements

- The diagram explains communication rather than code structure.
- External entities originate or receive information.
- Processes transform data or make decisions.
- Data stores retain information beyond one interaction.
- Named flows show what crosses each connection.
- **Entity:** Browser or provider
- **Process:** API or worker
- **Store:** Database or export bucket

### Slide 12: Trust Boundaries

- A boundary marks a change in authority or assumptions.
- The browser cannot choose its own authoritative identity.
- The API must validate data before internal use.
- A worker must verify the context of each queued job.
- A database credential must grant only required operations.
- **Browser:** User-controlled state
- **API:** Authentication and policy
- **Database:** Scoped service permissions

### Slide 13: Flow Walkthrough: Reading a Note

- A request carries both identity context and object identity.
- The browser sends a note identifier and session credential.
- Authentication resolves a trusted principal.
- The API checks access to that specific note.
- The response contains only fields permitted for the reader.
- Python / conceptual object policy
- def read_note(principal, note_id):
- note = repository.find(note_id)
- if note is None:
- raise NotFound()
- if not policy.can_read(principal, note):
- raise Forbidden()
- return public_note_fields(note)
- **i. Implementation note:** The repository, policy, and exceptions are application abstractions. Authentication runs before this function.

### Slide 14: Flow Walkthrough: Exporting Notes

- Asynchronous work creates additional security decisions.
- The API authorizes the requested export scope.
- The job records an authoritative requester and bounded selection.
- The worker checks access again where policy requires it.
- The download endpoint enforces access and expiry.
- **Submit:** Authorize scope
- **Execute:** Bound work and access
- **Download:** Protect the result

### Slide 15: Threat Enumeration with STRIDE

- STRIDE provides prompts for finding different failure modes.
- Spoofing concerns false identity and impersonation.
- Tampering concerns unauthorized changes.
- Repudiation concerns disputed actions without adequate evidence.
- Disclosure, denial of service, and privilege escalation complete the prompts.
- **Identity:** Spoofing
- **Data:** Tampering and disclosure
- **Authority:** Escalation of privilege

### Slide 16: Spoofing Scenarios

- A claimed identity needs trustworthy verification.
- A request body may claim another user's identifier.
- An unsigned webhook may impersonate a trusted service.
- A stolen session may allow impersonation until revoked.
- Identity controls must match the actor and communication channel.
- **Claim:** User ID in payload
- **Verification:** Validated credential
- **Test:** Forged identity is ignored

### Slide 17: Tampering Scenarios

- Integrity checks must protect authoritative state.
- An edit request may attempt to change owner_id.
- A queue payload may alter the requested export scope.
- An object reference may point outside the caller's tenant.
- Explicit field mapping reduces unintended updates.
- **Fields:** Reject owner changes
- **Jobs:** Verify message context
- **State:** Preserve tenant boundaries

### Slide 18: Repudiation and Audit Evidence

- Useful audit events explain sensitive decisions.
- Record actor, action, target identifier, outcome, and time.
- Protect event integrity and restrict log access.
- Use correlation identifiers across API and worker events.
- Avoid logging credentials or private note bodies.
- **Actor:** Resolved identity
- **Outcome:** Allowed or denied
- **Correlation:** Request and job IDs

### Slide 19: Information Disclosure

- Data can escape through more than successful responses.
- An error may reveal another user's note metadata.
- A list endpoint may return fields that detail views hide.
- Logs and exports may bypass ordinary view restrictions.
- Response schemas and access tests reduce accidental exposure.
- **Responses:** Explicit field selection
- **Errors:** Consistent external detail
- **Exports:** Same access policy

### Slide 20: Denial of Service

- Resource limits protect legitimate users.
- Bound request size before expensive processing.
- Limit list sizes, export ranges, and queued work.
- Use timeouts and cancellation for slow dependencies.
- Test rejection paths as well as normal throughput.
- **Input:** Maximum body size
- **Work:** Export quotas
- **Dependency:** Timeout and cancellation

### Slide 21: Elevation of Privilege

- Permission checks must follow the requested operation.
- A student must not activate an administrative field.
- Support access should not imply unrestricted exports.
- Service accounts need distinct, minimal permissions.
- Authorization must cover direct and background operations.
- **User:** Operation-specific policy
- **Support:** Scoped tools
- **Service:** Minimal credentials

### Slide 22: Abuse Cases

- An abuse case describes an unwanted outcome in context.
- Name the actor, precondition, action, and affected asset.
- State the security property that the scenario violates.
- Link each case to the relevant data flow or entry point.
- Keep proposed controls separate from the threat description.
- **Actor:** Authenticated student
- **Action:** Requests another user's note
- **Harm:** Private text is disclosed

### Slide 23: Attack Trees

- Alternative paths reveal where one control is insufficient.
- Start with an unwanted goal such as reading a private note.
- Separate alternative paths from steps that must all succeed.
- Include application, export, and support-tool paths.
- Use the tree to find missing coverage and shared dependencies.
- **Goal:** Read a private note
- **Path A:** Missing API policy
- **Path B:** Exposed export result

### Slide 24: Business Logic Threats

- Valid values can still form an invalid workflow.
- Repeated invitations may exhaust messaging capacity.
- A revoked share may remain usable through cached access.
- An export may run after the requester loses permission.
- Model state transitions and timing, not only request syntax.
- **State:** Active or revoked
- **Time:** Request versus execution
- **Invariant:** Current access governs disclosure

### Slide 25: Risk Assessment

- Risk ratings support prioritization under uncertainty.
- Explain reachability, required privileges, and exploit conditions.
- Estimate the harm to users and service operation.
- Record uncertainty instead of disguising it as precision.
- Use a consistent local scale across scenarios.
- **Likelihood:** Conditions and exposure
- **Impact:** Harm and affected scope
- **Confidence:** Evidence and unknowns

### Slide 26: Risk Scoring Example

- A teaching scale helps teams discuss priorities.
- Use likelihood 1 to 3 and impact 1 to 3 for this exercise.
- Missing object authorization may score 3 × 3 = 9.
- A low-exposure error-detail issue may score 1 × 2 = 2.
- These illustrative scores are not measured probabilities.
- **High:** 7–9 in this exercise
- **Medium:** 4–6 in this exercise
- **Low:** 1–3 in this exercise

### Slide 27: Risk Treatment Decisions

- Every tracked risk needs a deliberate disposition.
- Mitigate by changing design or adding a verified control.
- Avoid by removing a risky feature or workflow.
- Transfer responsibilities through an explicit agreement.
- Accept only with an accountable owner and review date.
- **Treatment:** Chosen action
- **Owner:** Accountable decision-maker
- **Review:** Date and trigger

### Slide 28: The Risk Register

- A register makes unresolved work visible.
- Record ID, scenario, affected flow, and initial rating.
- Record the control, implementation owner, and deadline.
- Link acceptance criteria and verification evidence.
- Track residual risk after the control is implemented.
- **TM-01:** Cross-user note read
- **Control:** Object authorization
- **Evidence:** API negative test

### Slide 29: Security Requirements

- A requirement specifies observable protection behavior.
- State the actor, asset, operation, and required condition.
- Specify denial behavior without exposing private details.
- Define measurable limits where they matter.
- Link the requirement to the risk it addresses.
- **Vague:** The API must be secure
- **Specific:** Only permitted readers get a note
- **Evidence:** Denied cross-user request

### Slide 30: Abuse Case to Acceptance Criteria

- Acceptance criteria make a risk testable.
- Given Alice owns a private note and Bob has no share.
- When Bob requests that note through any read endpoint.
- Then the API returns the documented denial response.
- And the response and logs contain no private note text.
- Python / conceptual API test
- def test_bob_cannot_read_alices_note(api,
- bob, alice_note):
- response = api.get_note(alice_note.id,
- as_user=bob)
- assert response.status_code == 403
- assert alice_note.body not in response.text
- **i. Implementation note:** The fixture API is illustrative. Use the documented 403 or non-disclosing 404 policy consistently.

### Slide 31: Traceability

- A short chain connects a design concern to code evidence.
- TM-01 identifies unauthorized cross-user disclosure.
- SR-01 requires object access enforcement.
- AC-01 defines allowed and denied outcomes.
- TEST-01 exercises both outcomes through the real API.
- YAML / traceability record
- threat: TM-01
- asset: private_note
- requirement: SR-01
- control: object_read_policy
- criteria:
- - permitted_reader_receives_note
- - unrelated_user_receives_no_content
- evidence: TEST-01
- owner: api_team
- **i. Implementation note:** Identifiers should stay stable when code or test filenames change.

### Slide 32: Control Selection

- A control must address the cause of the threat.
- Input validation constrains acceptable structure and values.
- Authorization determines who may act on an object.
- Output encoding preserves data meaning in a target context.
- Rate limits and quotas constrain resource consumption.
- **Cause:** Missing access decision
- **Control:** Object policy check
- **Limit:** Validation alone cannot grant access

### Slide 33: Residual Risk and Trade-offs

- A completed fix may leave other paths open.
- An API fix does not automatically protect old export files.
- A cache may continue serving data after revocation.
- A monitoring control detects harm without preventing it.
- Document remaining exposure and the next review trigger.
- **Coverage:** All disclosure paths
- **Trade-off:** Cache freshness and cost
- **Residual:** Previously downloaded copies

### Slide 34: Threat Model Review

- Review quality depends on concrete coverage questions.
- Can each sensitive flow be traced across a boundary?
- Does each important threat have a control or disposition?
- Do tests exercise failure and negative cases?
- Do assumptions still match the deployed architecture?
- **Coverage:** Flows and assets
- **Evidence:** Tests and decisions
- **Freshness:** Architecture changes

### Slide 35: Lab 2: System Model

- Teams create a defensible model of the local toy API.
- Use only the supplied application and synthetic notes.
- Draw client, API, database, export worker, and storage.
- Label sensitive flows and trust boundaries.
- Submit the diagram with scope and assumptions.
- **Artifact:** System diagram
- **Scope:** Local synthetic application
- **Review:** Peer boundary walkthrough

### Slide 36: Lab 2: Threat Workshop

- Teams produce scenarios before selecting controls.
- Identify at least six scenarios across several STRIDE prompts.
- Include one asynchronous or business-logic scenario.
- Rate each risk with a short explanation.
- Choose three priorities and justify the selection.
- **Discover:** Six threat scenarios
- **Assess:** Likelihood and impact
- **Prioritize:** Three justified decisions

### Slide 37: Lab 2: Requirements Workshop

- Each selected risk becomes an implementation contract.
- Write one testable requirement for each priority risk.
- Add positive, negative, and failure acceptance criteria.
- Assign control owners and evidence identifiers.
- Record any accepted residual risk.
- **Requirement:** Observable behavior
- **Criteria:** Allowed and denied cases
- **Traceability:** Threat-to-test links

### Slide 38: Lab 2: Review and Submission

- The submission should support another team's review.
- Deliver the diagram, assumptions, and risk register.
- Include three requirements with acceptance criteria.
- Attach one negative API test and its expected result.
- Explain one trade-off and one remaining uncertainty.
- **Model:** Clear system boundaries
- **Decisions:** Prioritized controls
- **Evidence:** Reproducible test

### Slide 39: Week 2 Knowledge Check

- Use scenario reasoning rather than memorized labels.
- Why does a valid note ID still require authorization?
- Which trust boundary does a queue message cross?
- What evidence would justify a lower residual-risk rating?
- Which change would require updating the threat model?
- **Answer 1:** Syntax does not establish permission
- **Answer 2:** Producer to worker context
- **Answer 3:** Verified coverage and assumptions

### Slide 40: Week 2 Summary and Reading

- The threat model guides the implementation work in Week 3.
- Assets and flows define the scope of protection.
- Threat scenarios explain failures and likely consequences.
- Requirements and tests turn decisions into evidence.
- Read the OWASP Threat Modeling Cheat Sheet before the next lab.
- **Model:** Assets and boundaries
- **Decide:** Controls and residual risk
- **Next:** Validation and encoding

## Course Slide References

- https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
