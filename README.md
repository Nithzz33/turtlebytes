# PeopleCore

PeopleCore is a local HR and recruiting prototype with role-scoped access, Supabase PostgreSQL persistence, required resume attachments, candidate application tracking, and an optional private AWS S3 document store.

## Supabase setup

Supabase is the default database. The app connects server-side over SSL to a dedicated `peoplecore_runtime` database role and stores its tables in the private `peoplecore` schema. Row-level security is enabled for the app role; these tables are not exposed through the public Data API. The project `peoplecore-hr` is in `ap-south-1`.

Copy `.env.example` to `.env` only if you need to recreate the local settings. The project-specific connection URL and generated runtime password are stored in the ignored local `.env`; do not commit or share that file. Install dependencies and start the app:

   ```powershell
   python -m pip install -r requirements.txt
   npm run dev
   ```

The Supabase schema is provisioned in the project. On first app start, PeopleCore seeds four role demo accounts plus one reference job and one reference application. The previous SQLite demo database and its larger seed set were removed.

| Role | Demo login | Password |
| --- | --- | --- |
| HR administrator | `hr@demo.com` | `People#2026` |
| Hiring manager | `manager@demo.com` | `People#2026` |
| Candidate | `candidate@demo.com` | `People#2026` |
| Employee | `employee@demo.com` | `People#2026` |

MySQL remains available only when `PEOPLECORE_DB_BACKEND=mysql` is explicitly set. SQLite remains available only when `PEOPLECORE_DB_BACKEND=sqlite` is explicitly set.

## Deploy on Vercel

PeopleCore includes a Vercel Python Function adapter at `api/[...path].py`; it exposes the existing API through the supported `BaseHTTPRequestHandler` runtime while the root HTML, CSS, and JavaScript are served as static files. `.python-version` pins Python 3.12, and `vercel.json` applies security headers.

Connect the private GitHub repository to the Vercel project and set these **Production** variables in Vercel before using the app:

- `PEOPLECORE_DB_BACKEND=supabase`
- `SUPABASE_DB_URL` and `SUPABASE_SSLMODE=require`
- `PEOPLECORE_JWT_PRIVATE_KEY` and `PEOPLECORE_JWT_PUBLIC_KEY` with the corresponding PEM contents from the local key pair
- `PEOPLECORE_JWT_AUDIENCE=peoplecore-web`
- `PEOPLECORE_JWT_ISSUER=https://<your-production-domain>` (if omitted, PeopleCore uses Vercel's deployment URL)
- `PEOPLECORE_COOKIE_SECURE=1`
- `PEOPLECORE_CAREERS_API_KEY` for the external careers integration

Mark database credentials, the private key, and the integration key as sensitive environment variables. Do not commit `.env` or `.secrets/`. The Vercel deployment uses a 3 MB resume limit so base64 application payloads fit the Functions request limit; local development retains its 5 MB limit. The Supabase schema must already be provisioned; serverless deployments do not run the local database initializer. Configure SMTP separately if rejection email delivery is needed.

## Resume storage

Each new application must include a readable PDF or DOCX resume up to 5 MB locally or 3 MB on Vercel. Every uploaded file is gzip-compressed before being stored in Supabase PostgreSQL as a BLOB by default. If a private S3 bucket is configured and the AWS SDK is installed, new files go to S3 instead. HR, the hiring manager assigned to the role, and the candidate who applied can view or download the file through an authenticated endpoint. Candidates can add or replace the resume on their own active applications; closed applications cannot be changed. Replacing a resume refreshes its advisory role-match score and records a profile update in the application history.

Optional S3 setup:

1. Install `python -m pip install -r requirements-s3.txt` to enable S3 support.
2. Review `infra/s3-bucket.tf`, set bucket name and region, and review the Terraform plan before applying it in your AWS account.
3. Set `PEOPLECORE_S3_BUCKET` and `PEOPLECORE_S3_REGION` in `.env`; configure AWS credentials through the normal SDK chain, preferably an IAM role.

The Terraform config blocks public access, enables versioning and AES256 server-side encryption, and denies non-TLS requests. Limit the app identity to `s3:PutObject` and `s3:GetObject` on the `peoplecore/resumes/*` prefix. PeopleCore does not create a bucket or transmit files to AWS until it is configured and a candidate submits a resume.

## Careers API and HR insights

- `GET /api/careers/jobs` is public and returns open requisitions.
- `POST /api/careers/applications` accepts the same JSON body as the candidate portal's application form. It requires a signed-in candidate session and CSRF token. The server stores the application, parses resume evidence locally, and returns an advisory role-match score.
- `POST /api/integrations/careers/applications` accepts applications from an external company careers site. It is a server-to-server endpoint requiring `Authorization: Bearer <PEOPLECORE_CAREERS_API_KEY>`. Keep the key on the external site's backend; do not call it from public browser JavaScript. Cross-origin browser access is not enabled.
- The integration endpoint accepts the same JSON `job_id`, `details`, and `resume_file` shape as the candidate portal. Required details include `full_name`, `email`, `phone`, `location`, `work_authorization`, `experience_years`, `education`, `skills`, `experience_summary`, plus `consent: "on"`; the resume is a PDF or DOCX with a base64 file body. Example:

  ```json
  {
    "job_id": 1,
    "details": {
      "full_name": "Alex Candidate",
      "email": "alex@example.com",
      "phone": "+1 555 0100",
      "location": "Remote",
      "work_authorization": "Authorized to work",
      "experience_years": "4",
      "education": "Bachelor's degree",
      "skills": "Workday, HR Operations",
      "experience_summary": "Four years supporting HR operations.",
      "consent": "on",
      "model_training_consent": "off"
    },
    "resume_file": {
      "filename": "alex-candidate.pdf",
      "base64": "<base64-encoded PDF bytes>"
    }
  }
  ```

  A successful response is HTTP 201 with the application ID, initial stage, and advisory match score. Duplicate applications for the same candidate and job return HTTP 409. New external applicants receive an internal candidate profile with an unusable random password; configure candidate account recovery/invitation before offering portal sign-in to externally imported applicants.
- `GET /api/applications/{id}` returns that application profile to its candidate, HR, or the manager assigned to the role. `GET /api/applications/{id}/resume` serves the attached file inline when possible.
- `PUT /api/applications/{id}/resume` lets a candidate add or replace the resume on their own active application. It requires a signed-in candidate session and CSRF token, accepts PDF/DOCX up to the configured request limit, and refreshes the advisory score. HR and the assigned manager have view access only; employees cannot access candidate applications or resumes.
- `GET /api/analytics/jobs` is available to HR and hiring managers. HR sees all requisitions; a manager sees only assigned requisitions. The response includes applicant totals and counts by pipeline stage, including rejected applications.

The HR and manager overview charts refresh every 30 seconds. HR can verify the screening notes in each application before changing a candidate's stage. Rejection is a human stage decision; only then does PeopleCore attempt a neutral email. To enable delivery, set `PEOPLECORE_SMTP_HOST`, `PEOPLECORE_SMTP_PORT`, `PEOPLECORE_SMTP_USER`, `PEOPLECORE_SMTP_PASSWORD`, and `PEOPLECORE_MAIL_FROM` in the private `.env`. Use TLS. If mail is not configured or delivery fails, the stage remains recorded and HR can retry from the application details.

## Candidate assessments

HR and hiring managers can create an assessment with three required sections—aptitude, logical reasoning, and coding—from the **Assessments** workspace. The starter set has 30 aptitude questions, 30 logical reasoning questions, and intermediate and advanced coding questions. Choose a time limit and deliver questions sequentially or on one page. Saved assessment cards show assignment and completion counts, provide a candidate assignment list, and let staff view the previous question set. Use **Duplicate & edit** to copy questions and settings to another open vacancy; publish the copy and assign it to that vacancy's active applicants. Existing attempts stay on the original question set. HR can assign it to applications for the selected requisition. Candidates see assignments in **My assessments**, can resume an in-progress assessment, and can save answers as they work. The server enforces the time limit and sequential question order. Multiple-choice answers receive an objective score; short answers and code are stored for a human reviewer. Candidate code is never executed.

All assessment endpoints require the signed-in session and CSRF validation for writes. HR can review all assignments; managers are restricted to requisitions assigned to them; candidates can read and submit only their own assignments. `peoplecore.assessments`, `assessment_questions`, `assessment_assignments`, `assessment_responses`, and `assessment_events` are stored in the private Supabase schema with RLS enabled and access granted to the app's backend role.

Starting an assessment requires fullscreen plus candidate consent to camera and microphone access. The browser keeps both media tracks active until submission or exit, and pauses the answer controls if fullscreen or either track is lost. The camera preview checks average lighting locally. A microphone meter reports coarse sound level locally; if the candidate separately opts in to activity telemetry, the app records only a throttled sound-activity event count. No audio/video content is recorded, retained, sent to the server, or analyzed for identity, speakers, face, eyes, mouth, gestures, or attention.

Optional activity telemetry records event type and server timestamp for a hidden tab, lost window focus, pointer leaving the viewport, supported keyboard/clipboard shortcuts, media-track interruptions, fullscreen exit, and coarse sound activity. It does not record pointer coordinates, keystrokes, typed content, screenshots, browser history, or raw media. Browser pages cannot reliably block the Windows key, identify movement to the operating system taskbar, detect installed extensions, or intercept every browser-level shortcut. These limits are shown to candidates; activity summaries are evidence counts, never misconduct findings or automatic rejection decisions. Camera and microphone permission are required to start; activity-event recording is optional.

Assessment API routes:

- `GET /api/assessments` lists role-scoped assessments for HR/managers or the signed-in candidate's assignments.
- `POST /api/assessments` creates an assessment with ordered question definitions.
- `POST /api/assessments/{id}/assign` assigns it to application IDs belonging to that requisition.
- `GET /api/assessments/{id}/assignments` and `GET /api/assessments/assignments/{id}` provide scoped staff review details.
- `POST /api/assessments/assignments/{id}/start`, `/responses`, `/events`, and `/submit` serve candidate sessions.
- `POST /api/assessments/assignments/{id}/review` saves an HR/manager score and notes.

## Resume-based screening and model training

PDF/DOCX text is parsed locally. Live matching uses only the role's required skill phrases, the application experience field, and education alignment. It does not send resume text to an LLM. Prompt-like lines are removed before skill matching, and suspicious text can be flagged for human review. HR and assigned managers see specific potential gaps, the evidence source, and what to verify in the full application. These notes are advisory; HR and managers make every stage decision.

Candidates have a separate optional checkbox to allow their resume to be used to improve matching. Only resumes with that consent are included in the feature preparation step. The workflow extracts four numeric, job-related features and writes no resume text, names, or contact details into the training CSV. It includes application and job IDs so reviewers can label the right role; those IDs can be linked back to people and must be protected as sensitive data. A reviewer must label each application `relevant=0` or `1` for its specific job; the system does not infer training labels from hiring outcomes.

```powershell
python -m pip install -r ai/requirements.txt
# If consented resumes are stored in S3, also install requirements-s3.txt.
python -m ai.prepare_resume_dataset
# Review ai/review/resume-relevance-labels.csv and fill the relevant column.
python -m ai.train_models ai/review/resume-relevance-labels.csv --epochs 100
```

Training requires at least 60 reviewed records, including 15 in each relevance class. It combines a PyTorch 64 → 32 → 16 network with validation-loss early stopping and `HistGradientBoostingClassifier`, then writes held-out metrics in a model card. No real resumes or labels are included here, so no model is trained by default. Metrics do not establish fairness or fitness for employment decisions; review data quality, subgroup performance, and local legal requirements before deployment.

## Access and limits

| Capability | HR administrator | Hiring manager | Candidate | Employee |
| --- | --- | --- | --- | --- |
| Read open jobs | All | Assigned | All | All |
| Create/publish requisitions | Yes | No | No | No |
| Read application details/resumes | All | Assigned roles | Own applications | No |
| Add or replace resume | No | No | Own active applications | No |
| Advance application stage | Any stage | Screening, shortlist, interview on assigned roles | No | No |
| Read stage audit trail | All | Assigned roles | No | No |
| Create and assign assessments | All jobs | Assigned roles | No | No |
| Take assigned assessments | No | No | Own assignments | No |
| Review assessment responses | All | Assigned roles | No | No |
| Submit application | No | No | Yes | No |
| Read employee profile | Employee list | No | No | Own profile |

The API enforces role and ownership rules. Passwords are PBKDF2 hashed; browser sessions use RS256 JWTs with pinned algorithm, issuer, audience, expiry, subject, and token ID checks. The JWT is also hashed in the database and must match an unexpired session row on every request, so logout and session revocation take effect immediately. CSRF tokens are stored as hashes and required for browser writes. Public routes are limited to login, session introspection, and the open careers listing; the external application intake uses its separate server-to-server bearer credential and can only submit applications. HR and manager roles have scoped hiring access, candidates can access their own applications, and employees cannot access candidate records.

This remains a local prototype, not SAP software or an SAP integration. It has no production identity management, encrypted database backups, retention/deletion workflow, document malware scanning, or employment-law review. Use fictional data until deployment and privacy controls are reviewed.
