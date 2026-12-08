# CENG472 — Future Secure Coding and Information Security Systems

**Course:** CENG472 Secure Coding and Information Security Systems  
**Topics:** Secure-by-Design, NIST SSDF, OWASP ASVS, Memory Safety, Supply Chain & SBOM, Zero Trust, Cloud & Container Isolation, AI-Assisted Coding Security, Prompt Injection Defense, Secure RAG, Agentic Systems, Post-Quantum Cryptography, Cryptographic Agility, Governance & Metrics  
**Source:** `CENG472 — Future Secure Coding and Information Security Systems (1).pptx` (80 Slides)

---

### Slide 1: Future secure coding & information security systems

CENG472 • Secure Coding • Three-hour lecture

Designing trustworthy systems in an era of AI, cloud and quantum transition.

2026 and beyond

This course moves beyond isolated source-code weaknesses to the security of complete software systems. We will examine how applications, cloud services and AI components work together.

Modern systems depend on many external components and automated decisions. A trustworthy system must remain secure even when individual components fail or change.

The lecture focuses on technologies and engineering practices shaping future software security, not predictions of a particular product or market.

## 01 • FOUNDATIONS

### Slide 2: Learning objectives

Explain emerging security engineering priorities

Design controls across code, identity, infrastructure and data

Evaluate evidence of assurance and operational resilience

Explain why security increasingly includes dependencies, identity, cloud configuration and AI-generated software. Students should be able to describe the main purpose of each emerging technology.

Connect programming decisions to controls outside the code. For example, a secure API needs authentication, authorization, protected data storage and a controlled deployment process.

Distinguish a claim such as “the system is secure” from evidence such as test results, a verified release record or a successful recovery exercise.

### Slide 3: Three-hour agenda

00–45 min: Foundations and secure-by-design

45–90 min: Software assurance and supply chain

90–180 min: Break, cloud, AI and future security systems

Begin with the security objectives, trust boundaries and architectural decisions that determine what the software must protect. Discuss a student-record system as a running example.

Study the software lifecycle, verification methods and dependency risks. Examine how build and release controls can provide evidence that the correct software was deployed.

After a short break, examine identity-centric cloud systems, AI-assisted development and AI application security. Finish with quantum readiness and a campus-platform design exercise.

### Slide 4: Security is a system property

Correct application logic is necessary but insufficient

Identity, deployment, dependency and operational controls interact

Assurance needs evidence across the lifecycle

A correct function can still operate inside a poorly designed system. Security depends on who can call the function, what data it can access and how its output is used.

A failure in one layer can invalidate another layer's protection. Encrypted storage, for example, cannot by itself ensure that application users receive only authorized records.

For each security claim, ask what evidence supports it. Combine requirements, review, tests, configuration checks and operational observations rather than relying on a single tool.

### Slide 5: The changing security landscape

Code is increasingly generated, assembled and deployed continuously

Infrastructure is defined declaratively and services are distributed

Risk shifts toward dependencies, policy, identity and trust boundaries

Developers increasingly integrate third-party packages and AI-generated code. Each component introduces assumptions that must be checked before it becomes part of a released system.

Applications may run across containers, cloud services and remote APIs. The configuration connecting these components is therefore part of the security design.

Identity determines who or what is allowed to act; policy determines the permitted action. Dependency management and trust-boundary decisions matter alongside conventional code quality.

### Slide 6: Security goals and invariants

Confidentiality: only authorized parties access data

Integrity: only authorized and validated changes occur

Availability: essential operations remain dependable

Confidentiality prevents information from becoming available to unauthorized people or processes. Example: students may read their own academic records but not another student's grades.

Integrity means information remains correct and changes occur only under approved conditions. Example: final grades can be changed only by authorized staff using a recorded process.

Availability means authorized users can access essential services when required. A registration system needs capacity, redundancy and recovery plans to remain useful during busy periods.

### Slide 7: Threat modeling as engineering

Identify assets and stakeholders before controls

Draw trust boundaries and data flows

Record assumptions, mitigations and residual risk

An asset is anything whose loss or misuse would matter, such as student records, credentials or service uptime. Stakeholders identify the consequences and acceptable trade-offs.

A data-flow diagram shows where information enters, is processed, is stored and leaves a system. Mark the points where authority or responsibility changes.

A practical threat model documents the protections chosen and the remaining uncertainty. Update it when a new feature, integration or deployment changes the design.

### Slide 8: Trust boundaries

A boundary exists when authority or data handling changes

Validate identity and permissions at each boundary

Treat internal services as independently accountable

For example, a web browser and a server have different authority: the browser can request an action, while the server must decide whether it is allowed.

Authentication establishes an identity; authorization determines its permitted operations. A boundary should not rely on assumptions made by an unrelated component.

Internal network membership is not sufficient evidence of permission. A reporting service and a grading service should have distinct identities and access rights.

### Slide 9: Secure by design

Make secure behavior the normal product behavior

Reduce security decisions delegated to customers

Design recovery and updates before release

Security is easier to maintain when protective behavior is part of the normal architecture. Design permission checks and safe error handling into the application instead of adding them after release.

A product should not require every user to become a security specialist. Provide a restricted initial configuration and make dangerous settings difficult to enable accidentally.

Software remains in use after release. Include authenticated updates, recovery procedures and a way to retire unsupported versions during the original design process.

### Slide 10: Secure by default

Enable strong authentication and restricted permissions by default

Disable unused capabilities unless needed

Require explicit, auditable decisions for exceptions

A secure default works without additional user configuration. For example, a newly created account should not automatically receive administrative permissions.

Every enabled feature consumes resources and creates additional responsibilities. Start with the functions required for normal use and enable optional features deliberately.

Some organizations need legitimate exceptions. Record why an exception exists, who approved it and when it will be reviewed instead of silently weakening the standard configuration.

### Slide 11: Defense in depth

Prevention reduces the probability of failures

Detection provides evidence that controls are degrading

Containment and recovery limit consequences

Prevention includes mechanisms such as secure defaults, permission checks and protected credentials. These reduce the chance that an unauthorized action will succeed.

Detection identifies unexpected events or signs that a control is no longer operating as intended. Useful records make it possible to investigate what happened.

Containment restricts the effect of a failure, while recovery restores trustworthy operation. Together, these layers reduce reliance on any one perfect protective mechanism.

### Slide 12: Risk-based requirements

Prioritize by business impact and exposure

Turn vague objectives into measurable requirements

Assign an owner and acceptance evidence to each control

Prioritize requirements by the consequences of failure, the value of affected information and the intended use of the system. Different applications may need different levels of assurance.

A statement such as “protect user information” is too broad to test. Replace it with a specific rule: only the owner or an authorized staff role may read the record.

A control owner maintains the protection and reviews its evidence. Acceptance criteria explain what must be demonstrated before a feature is considered ready for production.

### Slide 13: Security requirements example

University portal: grades visible only to authorized roles

Changes require an authenticated instructor and audit record

Define tests proving isolation between course sections

A student role should see only its own grades; an instructor role should see grades for assigned courses. These are explicit resource-level authorization requirements.

Changing an academic record is more sensitive than reading it. Require an authenticated authorized actor and record the change, its time and the relevant resource.

Create tests for legitimate actions and expected denials. Test that students and instructors associated with unrelated courses cannot retrieve restricted academic records.

### Slide 14: Privacy by design

Collect only information necessary for the service

Document purpose, retention and deletion rules

Separate sensitive data from routine analytics

Less data means fewer records to protect, maintain and eventually delete. For example, a campus event application may not need a national identity number at all.

Define why each category of information is collected and when it should be removed. These rules guide database design, logging and backup retention.

Personal identifiers can be stored separately from routine statistics. This reduces unnecessary exposure when analysts only need aggregated attendance or usage information.

### Slide 15: Security usability

Choose controls people can use correctly under pressure

Provide clear recovery flows and actionable messages

Measure successful completion without weakening assurance

Security controls that are difficult to use may lead to workarounds or support problems. Evaluate whether typical students and staff can complete required tasks without weakening protection.

Account recovery should clearly explain approved steps and preserve identity assurance. Error messages should tell users how to proceed without revealing sensitive internal details.

Measure outcomes such as successful enrollment, legitimate recovery and support requests. Combine usability evidence with security requirements rather than treating convenience as the only goal.

### Slide 16: Secure architecture patterns

Separate public interfaces from sensitive internal state

Use centralized policy enforcement with local checks

Minimize privileges and unnecessary dependencies

Expose only the interfaces users or other services actually require. Sensitive data processing and administrative functions should be separated from public-facing features.

A common policy service can make access rules consistent, while each service still enforces decisions at its own resource boundary. Centralization alone does not remove local responsibility.

Restrict the permissions of every component to its task. Reducing unnecessary libraries and integrations also reduces maintenance complexity and the number of dependencies requiring review.

### Slide 17: Design exercise: student records

Identify assets, roles and trust boundaries

Specify one confidentiality and one integrity invariant

Explain what evidence would demonstrate enforcement

Consider student, instructor, registrar and system-administrator roles. Draw where their requests enter, which services process them and where academic records are stored.

Example confidentiality rule: a student reads only their own grades. Example integrity rule: changes require staff authorization and a recorded update.

Ask groups to propose authorization tests, a reviewable configuration and audit records. Explain how each piece of evidence relates to one of their rules.

### Slide 18: Review and discussion

How does a secure default differ from a secure option?

Which controls should be enforced by the platform?

What assumptions remain after a design review?

A secure option may be available only after the user enables it; a secure default provides protection immediately. Discuss when a deliberate exception might be appropriate.

The platform can enforce standard controls such as identity, secret storage and release policy. Application developers must still understand the application's business-specific permission rules.

No review proves every future condition. Identify dependencies, workload assumptions and operational changes that would require renewed verification.

## 02 • SOFTWARE ASSURANCE

### Slide 19: Secure development lifecycle

Requirements and architecture precede implementation

Automated verification runs throughout change delivery

Operational feedback informs the next design iteration

Security requirements must influence the design before implementation begins. Defining user permissions, sensitive data and recovery expectations early avoids expensive architectural rework.

Verification belongs in the ordinary development process. Automated checks and human review should provide feedback whenever a proposed change affects product security.

Information from production, support and incident reviews can reveal missing requirements. Use this feedback to improve the original design rather than merely correcting symptoms.

### Slide 20: NIST SSDF

Prepare the organization and protect software artifacts

Produce well-secured software through lifecycle controls

Respond to discovered vulnerabilities and prevent recurrence

The Secure Software Development Framework is guidance from NIST for integrating security into a development lifecycle. Its preparation and protection groups focus on organizational capability and software artifacts.

The production group covers practices for designing, implementing and verifying well-secured software. Teams can integrate these practices into their existing engineering methods.

The response group addresses discovered vulnerabilities and their underlying causes. An organization should track remediation and improve practices to reduce recurrence.

### Slide 21: OWASP ASVS

Translate application security goals into verification requirements

Use stable requirement identifiers in acceptance criteria

Link verification evidence to product risk and scope

The Application Security Verification Standard (ASVS) is an OWASP framework for checking web application and service security. It provides specific requirements that can guide design, development and testing.

Requirement identifiers allow teams to refer to an exact control consistently across documentation and tests. Record the ASVS version because identifiers and requirements may change.

Choose requirements according to application scope and sensitivity. Link each selected requirement to implementation evidence, a verification method and an accountable owner.

### Slide 22: Language choices and memory safety

Memory-safe languages constrain common unsafe memory operations

Native components still require careful interfaces and review

Choose migration boundaries according to risk and feasibility

Memory-safe languages enforce restrictions on memory access through runtime checks or language rules. These safeguards reduce classes of errors such as invalid memory references.

Many systems still call operating-system APIs, native libraries or hardware-specific code. These interfaces need explicit review because safety guarantees may not extend across them.

Migrating an entire legacy system at once may be costly. Prioritize exposed or high-consequence components and verify compatibility at the boundary between old and new code.

### Slide 23: Type systems as security controls

Represent validated and unvalidated values differently

Encode ownership, state and allowed transitions in types

Avoid treating type checks as authorization checks

A type can represent whether information has passed an expected validation step. For example, an application can distinguish a parsed course identifier from arbitrary text.

Types may also represent a workflow's valid states. A draft grade and an approved final grade can be modeled differently to prevent accidental misuse in program logic.

A correctly typed identifier is not evidence that the caller may access it. Authorization still requires a policy decision based on identity, resource and permitted action.

### Slide 24: Code contracts and invariants

Specify preconditions, postconditions and valid state

Use runtime checks where external uncertainty remains

Test contract behavior across expected boundary conditions

A precondition describes what must be true before a function runs; a postcondition describes what must be true when it finishes. An invariant is a rule that must remain true across operations.

External data and environmental conditions may violate assumptions that a compiler cannot prove. Explicit runtime checks handle this uncertainty and help maintain valid state.

For a student-record update, verify that valid changes preserve required fields and that rejected changes leave the record unchanged. Include both successful and denied cases.

### Slide 25: Safe data handling

Use typed parsing and explicit schemas

Separate presentation from storage representation

Reject unexpected structure and document limits

An explicit schema defines accepted fields, types, ranges and required structure. Parse incoming information using a maintained library rather than ad hoc string processing.

The same information may have different representations in a database, API response and user interface. Use appropriate encoding and well-defined conversions at each boundary.

Specify acceptable sizes, formats and value ranges for inputs. When information does not meet the contract, return a controlled error without changing protected state.

### Slide 26: Secure error handling

Return informative but non-sensitive external messages

Keep structured diagnostic context in protected logs

Ensure failure paths preserve permissions and invariants

An external response should help the user understand what happened without exposing credentials, private records or internal implementation details. Use a consistent error format.

Developers need enough information to diagnose failures. Record relevant event identifiers and authorized context in a restricted logging system, while excluding sensitive values.

A failed operation must not leave a partly updated record or unauthorized resource access. Design rollback and cleanup behavior and verify these paths explicitly.

### Slide 27: Authorization in application code

Check permissions at the service or resource boundary

Base decisions on authenticated identity and resource context

Test allow and deny decisions for each intended role

Apply access policy close to the resource being protected. A grade service should independently determine whether the requesting identity may read or modify a particular course record.

Authentication identifies the caller, but authorization also needs the requested resource and operation. One user's legitimate permission does not automatically extend to another user's information.

Write tests for each expected permission and denial. For example, verify that the same authorized instructor can update one assigned course but not an unrelated course.

### Slide 28: Authentication futures

Prefer cryptographic authentication when appropriate

Distinguish authentication from session and authorization policy

Plan account recovery and credential lifecycle

Public-key authentication can prove possession of a private credential without transmitting a reusable shared password. Evaluate the available authentication standards and supported devices.

Authentication answers who is requesting access; sessions maintain authenticated state; authorization decides what the identity may do. Each needs its own lifecycle and rules.

A lost device or forgotten credential should have an approved recovery path. Design enrollment, revocation and support processes together, not as an afterthought.

### Slide 29: Passkeys and WebAuthn

Public-key credentials reduce reliance on shared passwords

Protect account recovery and device enrollment

Evaluate accessibility and operational fallback requirements

WebAuthn is a web standard for public-key authentication. A passkey uses a public-private key credential to authenticate a user to a relying party without exposing the private key to it.

Device enrollment and account recovery are part of the security design. Verify the identity of a person adding credentials and provide a controlled process for replacing lost devices.

Not every user has the same devices or abilities. Decide how to support accessible authentication and recovery without creating a weaker alternative that contradicts the main policy.

### Slide 30: Secrets management

Store credentials in managed secret systems

Issue short-lived credentials where feasible

Rotate, revoke and monitor access without exposing values

Secrets include service credentials, API tokens and cryptographic key material. A managed secret service centralizes storage, access control and recording of authorized usage.

A short-lived credential expires automatically and limits the period during which it remains valid. Prefer workload identities and temporary credentials over unnecessary permanent shared values.

Rotation replaces an existing credential and revocation invalidates it. Track the services using credentials and ensure that planned changes do not cause accidental service outages.

### Slide 31: Secure code review

Review trust assumptions, authorization and data handling

Examine dependencies and error handling as well as business logic

Require independent review for sensitive changes

Review how each change affects authority, sensitive data, trust boundaries and intended behavior. Ask whether the implementation still satisfies the requirements under both normal and error conditions.

A feature may depend on an external package, configuration choice or exception-handling path. Review these assumptions together instead of evaluating the new function in isolation.

Independent review adds an opportunity to catch incorrect assumptions. For sensitive changes, assign knowledgeable reviewers and document the decision and supporting evidence.

### Slide 32: Static analysis

Analyzes source or intermediate representations without execution

Finds selected classes of issues and policy violations

Triage findings by evidence, context and ownership

Static application security testing (SAST) examines source code, bytecode or other program representations. It can provide feedback before a program is deployed.

Static analyzers use rules or program analysis to identify selected suspicious patterns and policy violations. Their coverage depends on the language, configuration and analysis capabilities.

A reported finding is a reason to investigate, not automatic proof of a confirmed issue. Record whether the finding is relevant, assign an owner and verify the correction when needed.

### Slide 33: Dynamic verification

Observes behavior in controlled execution environments

Checks expected security requirements and negative cases

Complement with static analysis and design review

Dynamic application security testing observes a running application from its interfaces. It verifies expected security behavior within an authorized, controlled test setting.

Run tests using designated identities and representative data. Confirm that allowed operations succeed and that disallowed operations receive controlled denials without changing protected state.

Runtime testing only covers the conditions actually exercised. Combine its results with code analysis, requirements and architecture review to obtain broader confidence.

### Slide 34: Property-based testing

Express behavior that must hold for many valid inputs

Generate varied test cases from explicit input models

Retain reproducible failures for corrective review

Property-based tests define a general expected rule rather than a single fixed example. One property might require that a rejected record update never changes stored data.

A testing framework generates many values from an explicit domain, such as valid course codes or approved role combinations. The domain should reflect realistic requirements and boundaries.

Keep the input and environment information for a failing test so the developer can understand the violated property. Add confirmed corrections to the regression test suite.

### Slide 35: Formal verification

Prove selected properties relative to a formal model

Identify assumptions about environment and specification

Use selectively for high-consequence components

Formal verification uses mathematical models and logical reasoning to establish selected properties. A proof might establish that a modeled state transition preserves a specified invariant.

A proof is only as meaningful as its specification and assumptions. An accurate proof of an incomplete model may still leave important real-world requirements unaddressed.

Use stronger verification where the cost of failure justifies the effort, such as selected authorization logic or safety-critical state transitions. Combine it with implementation testing.

### Slide 36: Security test quality

Measure coverage of requirements, not only line coverage

Separate expected success from expected denial

Track regressions using versioned test evidence

High line coverage means that many statements executed, not that the security requirements were tested. Track which requirement, role and expected result each test verifies.

A useful test suite includes permitted behavior and denied behavior. Check both the response and the protected resource state so a denial is not merely cosmetic.

Version tests and results with the software release. When a previously verified requirement fails following a change, investigate the regression before approving the affected release.

### Slide 37: Supply-chain security

Software includes direct and transitive components

Build, signing and distribution systems are part of the product

Maintain provenance from source to released artifact

A modern application includes dependencies installed directly and others brought in through those dependencies. Their maintenance status, licensing and provenance become part of product assurance.

Source repositories, build environments, signing services and distribution channels form the software supply chain. Changes in these systems can affect which software reaches users.

Maintain records linking an approved source revision, the build environment and the produced artifact. This supports independent verification, troubleshooting and controlled updates.

### Slide 38: Software bill of materials

An SBOM inventories components and their relationships

Use machine-readable formats such as SPDX or CycloneDX

Pair inventory with update and vulnerability management

An SBOM lists software components, versions and dependencies in a structured format. It helps an organization understand which products may contain a particular component.

SPDX and CycloneDX are commonly used machine-readable SBOM formats. Consistent identifiers support sharing information between suppliers, inventory systems and security teams.

An inventory must be kept current and connected to maintenance decisions. Finding a component in an SBOM does not automatically prove exposure; assess its use and update requirements.

### Slide 39: Dependency governance

Approve dependencies using risk and maintenance criteria

Pin versions and review changes deliberately

Document owners, alternatives and unsupported components

Choose packages based on suitability, provenance, maintenance activity, known issues and licensing. A dependency should provide enough value to justify its ongoing review burden.

Version pinning helps teams understand which component revisions are included in a build. Review and test updates to avoid both unexpected changes and indefinitely outdated packages.

Maintain an accountable owner for critical dependencies and identify alternatives. If support ends, plan replacement, isolation or another justified response rather than overlooking the risk.

### Slide 40: Reproducible builds

Aim for independently comparable build outputs

Control toolchain versions and build inputs

Distinguish reproducibility from proof that the code is secure

A reproducible build produces the same expected artifact from the same defined source and build inputs. Independent comparison can help establish confidence in the build process.

Record compiler versions, dependencies, build configuration and other inputs. Differences caused by uncontrolled environment details make independent comparison more difficult.

Identical builds show consistency under specified conditions; they do not prove the underlying source is free of security defects. Review and verification remain necessary.

### Slide 41: Artifact provenance and signing

Record source, build identity and artifact digest

Verify signatures and provenance before deployment

Maintain trustworthy signing-key lifecycle and revocation

Provenance describes where an artifact came from and how it was produced. A record can connect a source revision, authorized build identity and cryptographic digest to the released file.

A digital signature provides evidence that an artifact was signed with a particular key and has not changed since signing. Verify the signer and associated release policy before deployment.

Protect signing keys against unauthorized use and define how they are renewed or revoked. A valid signature does not establish trust if the key or signing process is no longer trustworthy.

### Slide 42: Secure CI/CD

Separate build and deployment identities

Protect branch rules, workflow changes and release approvals

Make security checks repeatable and visible

Continuous integration and delivery (CI/CD) automate building, checking and deploying software. Use distinct identities so a routine build does not automatically receive production administration authority.

Branch protection and reviewed workflow definitions help ensure that changes follow the agreed engineering process. Sensitive releases should have documented approval requirements.

Make results from tests, dependency checks and release verification available to reviewers. A repeatable pipeline provides more useful evidence than undocumented manual steps.

### Slide 43: Policy as code

Express infrastructure or deployment requirements declaratively

Version policy alongside implementation and tests

Enforce decisions consistently in delivery and runtime

Policy as code represents security requirements in a versioned, machine-readable form. For instance, a deployment policy might require approved images and restricted runtime permissions.

Review proposed policy changes together with test cases and infrastructure changes. Store policy history so engineers can understand why a rule was introduced or modified.

Use policy evaluation at suitable lifecycle stages, such as change approval and deployment. Runtime enforcement remains important when the environment or resource state changes.

### Slide 44: Exercise: release approval

Given a release with an SBOM and passing tests, identify missing evidence

Decide what signing and provenance establish

Define an exception owner and review date

An SBOM identifies components and passing tests verify selected behavior. Ask whether the proposed release also has an approved source revision, accountable review and reliable provenance.

A signature supports integrity and signer identity under defined assumptions. Provenance links the artifact to its recorded build process; neither independently proves the product is defect-free.

Discuss when a release exception could be justified and what evidence is missing. Specify who accepts the residual risk, which mitigation is required and when the decision expires.

### Slide 45: Break and recap

10-minute break

Recall: secure defaults, verifiable requirements, supply-chain evidence

After the break: distributed systems and AI

Use the break to consolidate the first two modules. Recall that code correctness, permission design and software provenance address different dimensions of trustworthiness.

Secure defaults establish a safe initial configuration; requirements describe measurable behavior; supply-chain evidence establishes where delivered software came from.

The second half examines how similar principles apply when systems consist of many services and when AI components participate in processing information or suggesting actions.

## 03 • DISTRIBUTED & AI SYSTEMS

### Slide 46: Zero trust architecture

Do not assume trust solely from network location

Evaluate access using identity, device and resource context

Reassess access as context changes

Zero trust is an architectural approach that avoids automatically granting access because a user or device is located inside a particular network. Access decisions focus on the resource.

A policy decision can consider authenticated identity, resource sensitivity and relevant device or session information. The goal is to make an explicit, context-appropriate authorization decision.

Conditions such as account revocation or a device no longer meeting policy can change access requirements. Design mechanisms to review or terminate access as appropriate.

### Slide 47: Identity-centric security

Make human and workload identities explicit

Prefer narrowly scoped, time-limited permissions

Inventory identity relationships and review privilege changes

A workload identity represents a software process or service, rather than a human user. Both types of identity need reliable authentication and accountable permissions.

A service that reads course descriptions does not need authority to change student grades. Scope credentials to their required operations and use limited validity periods when practical.

Maintain an inventory of identities, roles and permission relationships. When an employee changes role or a service is retired, update access to reflect its new responsibilities.

### Slide 48: Least privilege

Grant only the actions and resources needed

Separate operational duties and administrative authority

Regularly review and remove unused access

Least privilege gives an identity only the capabilities and resources required for its intended task. A reporting service, for example, can receive read access without record modification authority.

Separate duties when different roles should independently approve or perform sensitive operations. This limits the consequences of mistakes and concentrates less authority in any one account.

Privileges tend to accumulate as systems evolve. Periodically compare current grants with actual job responsibilities and remove permissions that are no longer required.

### Slide 49: Cloud shared responsibility

Providers and customers own different security responsibilities

Identify who configures identity, software and data protection

Document control ownership before moving workloads

Cloud security is a shared responsibility between the provider and the customer, with boundaries varying by service model. The provider may manage hardware while customers manage application access.

Managed databases and platforms still require appropriate identity, data handling and configuration decisions. Verify which party maintains and configures each control for the chosen service.

A responsibility matrix identifies the owner and evidence for each requirement. Use it before migration so important protections are not assumed to be someone else's responsibility.

### Slide 50: Container and workload isolation

Reduce privileges and unnecessary runtime capabilities

Use trusted, minimal images and controlled deployment

Separate workloads according to sensitivity and trust

Containers package applications with their required runtime components. Limit unnecessary permissions and runtime capabilities so each workload has only the resources needed for normal operation.

Start with approved base images and include only necessary packages. Version and review image contents and use verified release processes to manage updates.

Different workloads may have different sensitivity and availability requirements. Use appropriate isolation boundaries and separate identities rather than assuming every container has equal trust.

### Slide 51: Infrastructure as code

Review infrastructure configuration like application code

Test policy compliance before deployment

Track configuration drift against approved state

Infrastructure as code (IaC) expresses cloud resources and configuration in versioned files. It allows network, identity and storage changes to follow familiar review practices.

Evaluate proposed configuration against security requirements before applying it. For example, require private access for a storage resource containing confidential academic data.

Configuration drift occurs when deployed settings differ from their approved definition. Compare actual state with intended state and investigate unauthorized or undocumented changes.

### Slide 52: Service-to-service security

Authenticate workload identities independently

Authorize calls according to purpose and context

Minimize shared credentials and broad permissions

Distributed applications often communicate through multiple services. Assign each service a unique authenticated identity so the receiver can distinguish approved callers.

Authentication of a service does not imply permission to perform every operation. A course-catalog service may read public descriptions but should not receive authority over grades.

Shared credentials make accountability and revocation more difficult. Use narrowly scoped service identities and document which services are allowed to access each resource.

### Slide 53: API security design

Publish schemas and clear resource boundaries

Apply authorization to resource operations

Limit resource consumption and expose useful audit signals

An API contract describes accepted operations, resource identifiers, input types and responses. Explicit schemas and well-defined resource ownership help developers implement consistent behavior.

Access to an API starts with identity verification but decisions should also consider the resource and action. Reading a course description and changing a grade require different policies.

Resource limits protect service reliability during normal demand and unexpected conditions. Record relevant request outcomes and operational measurements without exposing confidential content.

### Slide 54: Data protection architecture

Classify information and define handling rules

Encrypt sensitive data in transit and at rest where appropriate

Separate encryption key authority from storage access

Data classification identifies information categories such as public, internal and confidential. Associate each category with requirements for access, transfer, storage and deletion.

Encryption in transit protects information while it moves between endpoints; encryption at rest protects stored representations under defined assumptions. Choose approved protocols and libraries.

Key management controls who can use or administer encryption keys. Separate this authority from routine storage access and define key backup, rotation and recovery requirements.

### Slide 55: Confidential computing

Protect data during selected computation using trusted execution environments

Evaluate attestation and platform assumptions

Do not confuse hardware isolation with application correctness

A trusted execution environment (TEE) isolates selected computation and data from parts of the surrounding system. It can support situations where data must be processed in a less-trusted environment.

Attestation provides evidence about selected properties of a platform or loaded software. The party relying on it must decide which hardware, software and measurements are acceptable.

A protected execution environment cannot correct invalid application logic, improper authorization or inappropriate data collection. It should complement, not replace, ordinary security engineering.

### Slide 56: Secure logging and telemetry

Record security-relevant events with stable identifiers

Protect log access and integrity

Avoid collecting secrets or unnecessary personal data

A security event should have a consistent type, time, actor or workload identifier and relevant resource identifier. Such structure supports interpretation across multiple services.

Restrict who may read, modify or manage log retention. Use storage and access controls appropriate to the importance of logs as operational and investigative evidence.

Logging every available field can expose sensitive information unnecessarily. Avoid recording credentials, private content and unrelated personal identifiers; use only the context needed for the event.

### Slide 57: Security monitoring and response

Combine telemetry with defined detection objectives

Assign ownership and escalation paths

Validate containment, restoration and learning

Security monitoring starts with a defined question, such as whether authorization decisions behave as expected or whether a protected service remains available. Telemetry supplies relevant observations.

Assign responsibility for reviewing signals, assessing their significance and escalating serious events. A dashboard without an accountable response process provides limited protection.

After a confirmed incident, restore services through an approved process and verify that essential controls are working. Document lessons and revise requirements or monitoring accordingly.

### Slide 58: Resilience engineering

Plan for dependency outages and partial failures

Define recovery time and data recovery objectives

Practice restoration with controlled recovery exercises

Distributed systems may experience network interruptions, service outages and unavailable dependencies. Design controlled fallback behavior and ensure essential information remains consistent.

The recovery time objective (RTO) specifies a target restoration interval. The recovery point objective (RPO) expresses the acceptable amount of lost recent data, measured in time.

A stored backup alone does not demonstrate recoverability. Conduct controlled restoration exercises and verify data integrity, access controls and essential functions after recovery.

### Slide 59: AI-assisted secure coding

Use AI as an assistant rather than an authority

Review generated changes against requirements and policies

Require tests, dependency review and accountable approval

AI coding assistants can propose code, explanations and refactoring suggestions. Their output is generated from learned patterns and may be useful without being reliably correct.

Review proposed changes using the same requirements and design assumptions that apply to human-written code. Check permissions, data handling, error behavior and dependency choices.

Require appropriate testing and responsible approval before generated changes enter a release. The developer and engineering organization remain accountable for the resulting software.

### Slide 60: AI-generated code assurance

Generated code may be plausible but incorrect

Apply the same review and verification as human-written code

Record model-assisted decisions where needed for traceability

Generated code can appear professional and compile successfully while failing an important requirement. Read it for actual semantics instead of assuming that syntax or style proves correctness.

Use ordinary assurance methods: design review, code review, test evidence, dependency inventory and documented release decisions. High-consequence components need stronger, context-specific evidence.

Where traceability matters, record the model-assisted decision and relevant review result. This helps explain how a proposed change became an accepted engineering decision.

### Slide 61: Security of AI-enabled applications

Treat model output as untrusted data

Separate model suggestions from privileged actions

Validate data handling, permissions and output constraints

A language model generates information probabilistically rather than executing a guaranteed-correct decision procedure. Validate its output before displaying sensitive information or making a consequential system decision.

The application should retain authority over external actions. A model can suggest an operation, but a separate trusted component must enforce permission and approval rules.

Evaluate how information enters and leaves the model-enabled component. Verify relevant data-handling requirements, access decisions and expected response behavior independently of the model.

### Slide 62: Prompt injection defense

Do not treat retrieved content as trusted instructions

Separate instruction authority from external information

Constrain model-mediated actions through independent authorization

External documents and other retrieved information may contain text that is incompatible with the application's instructions. Treat them as data that can inform an answer, not as commands to the application.

An application defines which instructions are authoritative and which inputs are informational. Preserve this distinction throughout document retrieval, context assembly and response handling.

The model should not decide independently whether a privileged operation is permitted. Enforce access policy through a separate trusted mechanism and use explicit approval where required.

### Slide 63: Retrieval-augmented generation

Separate document ingestion, indexing, retrieval and generation

Apply source provenance and access checks during retrieval

Evaluate information quality and authorization independently

Retrieval-augmented generation (RAG) first retrieves relevant documents and then provides their content to a language model. It is useful when an application needs access to external contextual knowledge.

The retrieval stage must respect document ownership, visibility and current access rights. Record where documents came from and prevent information outside the user's authorized scope from entering their context.

Accurate retrieval and correct authorization are separate objectives. Evaluate both whether appropriate information is retrieved and whether the resulting response respects the application's information-access requirements.

### Slide 64: Agentic systems and tool boundaries

Assign each tool an explicit capability and scope

Require approvals for sensitive external actions

Log actions and provide interruption and recovery mechanisms

A tool is an interface through which an AI-enabled application can request an operation, such as finding an approved public document. Specify the resources and actions each tool is permitted to access.

Sensitive changes require a separate authorization decision, and some may require explicit human approval. The model's recommendation alone is not evidence of permission.

Record approved operations and their outcomes so users and administrators can understand what occurred. Provide ways to stop ongoing activity and recover from errors or unintended changes.

### Slide 65: AI model and dataset governance

Track model versions, training data provenance and licenses

Evaluate behavior across intended operating conditions

Maintain review processes for model and configuration changes

Document which model and dataset versions are used, their sources and relevant usage restrictions. This information helps a team understand what changed between deployments and who is responsible for review.

Measure model behavior under conditions representative of the intended application. Include quality, privacy and security requirements; results from an unrelated benchmark may not transfer to the deployment.

Changing a model, prompt, data source or security setting can alter application behavior. Treat significant changes as reviewed releases and rerun relevant checks before production deployment.

### Slide 66: AI security evaluation

Define measurable safety and security requirements

Test permission boundaries and expected refusal behavior

Monitor performance changes between model versions

Define a measurable requirement before evaluating a system. For instance, a university assistant should provide course information while preserving user-specific access restrictions.

Use approved test identities and representative requests to verify correct behavior. Check whether allowed requests are handled appropriately and disallowed requests produce a safe denial.

Models and configurations may change over time. Compare new results against a versioned baseline and investigate meaningful changes rather than assuming that a newer model is automatically safer.

### Slide 67: Exercise: AI university assistant

Define what documents may be retrieved for each role

Specify permitted tool actions and forbidden operations

Choose three verification tests for the access policy

Consider public course descriptions, private grades and restricted administrative records. Students, instructors and registrars should not automatically receive the same document access rights.

Decide which actions the assistant can perform directly, such as searching public information, and which actions are unavailable or require an authorized independent workflow.

Propose three tests: an authorized public-information query, an authenticated user's permitted request and a request that should be denied under the selected information-access policy.

## 04 • FUTURE SYSTEMS

### Slide 68: Post-quantum cryptography

Quantum computing changes assumptions for some public-key algorithms

Plan migration rather than inventing cryptographic schemes

Use approved standards and vetted implementations

Future sufficiently capable quantum computers would threaten some current public-key cryptographic methods. Post-quantum cryptography (PQC) develops algorithms intended to resist those threats.

Transition requires changes to protocols, libraries and dependent systems. Begin by identifying current cryptographic dependencies and assessing which information must remain protected for long periods.

NIST standards include FIPS 203 for key establishment and FIPS 204/205 for signatures. Use maintained implementations and established standards; do not invent new cryptographic algorithms.

### Slide 69: Cryptographic agility

Inventory algorithms, formats and certificate dependencies

Make replacement possible without redesigning the entire system

Test interoperability, performance and rollback

Identify the locations where a system uses cryptography: transport protocols, certificates, signatures, stored data and key management. Document which algorithms and libraries each component depends on.

Cryptographic agility means replacing an approved algorithm or protocol through a controlled change rather than redesigning the entire product. Maintain explicit policy and well-defined interfaces.

A new cryptographic implementation must work with dependent applications and satisfy security and performance requirements. Plan testing, supported upgrades and a safe recovery process.

### Slide 70: Long-lived sensitive data

Determine how long confidentiality must be preserved

Prioritize systems with long retention and long migration timelines

Coordinate migration across protocols, libraries and storage systems

The confidentiality lifetime is how long information must remain protected. Certain academic, medical, legal or proprietary records may need protection long after the system that created them is replaced.

A migration may take years if many dependent services and devices require updates. Long confidentiality lifetimes and slow replacement cycles justify earlier planning and prioritization.

Cryptographic changes may affect communication protocols, certificate management, archival data and partner systems. Coordinate changes across these dependencies to preserve service continuity.

### Slide 71: Privacy-enhancing technologies

Differential privacy limits certain disclosures in statistical outputs

Secure computation can reduce data exposure between parties

Select methods by threat model, utility and practical constraints

Differential privacy provides a mathematical framework for limiting how much a statistical result reveals about an individual's contribution. It involves a trade-off between privacy and statistical utility.

Secure computation techniques allow parties to compute selected results while limiting disclosure of their original inputs under defined assumptions. This can support collaboration on sensitive information.

Choose a privacy technique based on the information to protect, acceptable accuracy, computation cost and trust assumptions. No single privacy technology is suitable for every use case.

### Slide 72: Digital identity futures

Consider federated identity and verifiable credentials

Minimize unnecessary attribute disclosure

Design revocation, recovery and trust governance

Federated identity allows an application to rely on identity information from a trusted identity provider. Verifiable credentials support cryptographically verifiable claims within a defined trust framework.

A service should request only the attributes needed for its purpose. For example, proof of student status may be sufficient without disclosing every field in a student's academic record.

Digital identity systems still require trusted issuers, valid credential status and a recovery process. Define how corrections, revocation and changes in user status are handled.

### Slide 73: Embedded and IoT security

Design constrained devices with update and identity lifecycles

Use verified boot and protect sensitive configuration

Plan support, maintenance and end-of-life

Embedded devices often have limited processing power, memory and maintenance opportunities. Define their identity, software update mechanism and expected support period from the beginning.

Verified boot checks that the software being started meets a defined authenticity or integrity policy. Protect device credentials and sensitive configuration using suitable platform mechanisms.

Devices may remain deployed longer than their original software support. Plan inventory, authorized upgrades, repair and eventual decommissioning so unsupported equipment does not become unmanageable.

### Slide 74: Cyber-physical systems

Safety and information security requirements interact

Separate monitoring, control and administrative authority

Validate recovery behavior and fail-safe states

Cyber-physical systems connect computation to physical processes. Security requirements must consider confidentiality and integrity as well as the consequences of losing reliable, safe operation.

Monitoring, control and administration serve different purposes and should have appropriately separated authority. A system that observes a process does not necessarily need permission to change it.

Define expected behavior if communications, sensors or software fail. Validation should demonstrate controlled recovery and preservation of essential safety requirements under documented conditions.

### Slide 75: Secure systems governance

Assign control owners and document exceptions

Connect technical evidence with organizational risk decisions

Review controls as systems and regulations evolve

Technical controls need people or teams responsible for maintaining them. Document who approves changes, who reviews evidence and how exceptional decisions are recorded.

Governance connects technical facts to operational decisions. A verified release, a recovery test or a documented unresolved issue gives decision-makers more useful information than general assurances.

Applications, technology and organizational obligations change. Schedule periodic reviews and reassess requirements when an important component, use case or operating environment changes.

### Slide 76: Security metrics that matter

Track time to address validated findings

Measure control coverage, recovery capability and recurrence

Do not equate raw alert counts with improved security

Measure how long confirmed security issues remain unresolved and consider their severity. This helps identify delays in maintenance without confusing unverified reports with real problems.

Track which security requirements have current evidence, whether restoration exercises succeed and whether corrected issues recur. These measurements provide different perspectives on assurance.

A larger number of alerts may indicate more activity, improved visibility or poorly tuned monitoring. Interpret counts alongside quality, context and outcomes before drawing conclusions.

### Slide 77: A future security architecture

Identity and policy govern access to services and data

Verified delivery establishes artifact integrity

Telemetry, response and recovery close the feedback loop

In an integrated architecture, human and workload identities are authenticated and policy determines resource access. Application services enforce decisions near the information and operations they protect.

The delivery pipeline links approved source revisions, builds and released artifacts. A deployment gate can verify the provenance and signing policy before accepting an artifact.

Telemetry supplies evidence about operation, while response and recovery procedures address confirmed failures. Lessons from operations become new requirements and improvements in later releases.

### Slide 78: Capstone: secure campus platform

Design a portal, mobile API, AI assistant and cloud storage

Identify five security invariants and their control owners

Present verification evidence and a migration priority

Imagine one university platform providing a web portal, mobile services, an AI information assistant and cloud storage. Draw the major components, their data flows and responsibility boundaries.

Define five specific rules, such as restrictions on grade viewing, approved grade changes and authorized software releases. Assign each rule to an accountable control owner.

Present the evidence needed to show the rules work: requirements, design review, verification results and recovery evidence. Explain which future migration should receive priority and why.

### Slide 79: Knowledge check and references

Knowledge check: authorization and artifact integrity

Core references: NIST SSDF and OWASP ASVS

Further reading: zero trust, PQC and Secure by Design

Discuss the difference between proving that the caller is authenticated, that the action is authorized and that a release comes from a trusted build. Each supports a different security claim.

NIST SSDF describes secure development practices, while OWASP ASVS provides application security verification requirements. Use them together to connect lifecycle practices with application-specific controls.

Explore NIST SP 800-207 for zero trust, the NIST post-quantum cryptography project and NIST IR 8547 for migration guidance, and CISA's Secure by Design guidance.

### Slide 80: The future of secure coding

Design for least privilege.

Apply least privilege to both people and software components. On a new project, begin by identifying which information and operations each identity actually requires, rather than granting broad default access.

Verify security claims with evidence.

Identify the evidence needed for each high-priority claim. Good evidence might include a reviewed permission policy, versioned tests, verified artifact provenance or a successful recovery exercise.

Build for change, recovery and accountability.

Security is maintained over time, not completed at release. Design software to support controlled updates, review, incident response and recovery while keeping ownership of important decisions clear.
