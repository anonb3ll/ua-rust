# People and agents working in parallel

> **Status.** Design for epic #3404. All four slices are built.

One person runs several agents at once. The hub coordinates the agents well,
but it does not look after the person's attention. Three things are missing:

1. A session does not say what it is doing. `agent_sessions` has `task_id`,
   but hook-registered sessions leave it empty.
2. A question for a person has nowhere to go. It waits in one chat window, and
   the agent often stops until somebody finds it.
3. There is no single list of what needs a person. Approvals have a page.
   Questions and manual steps do not.

## Rules

- **An answer is information, never authority.** Answering a question approves
  nothing. A gated call still parks an approval bound to its exact payload,
  and no tool reads an answer to admit a call.
- **A default never stands in for a go.** A question marked `needs_go` can have
  no default. The hub cannot tell whether an unmarked question should have been
  marked, so the first rule is the real protection.
- **Only a verified person answers.** An agent can ask, read and withdraw its
  own questions. It cannot answer one, its own included.
- **The hub never guesses.** If it cannot tell which session made a claim, it
  links none.
- **No second task list.** Questions are a small record of their own. Tasks,
  messages, sessions and approvals keep their present meaning, and the queue is
  a view over them.
- Every new table carries `org_id`; every write appends a ledger event in the
  same transaction. The event names ids and states, not question or answer text.
  The mail that carries an answer is an ordinary message: its own
  `agent.message.inform` event holds the text, unless message retention is on.

## Slice 1: sessions say what they are doing

`session_list`, `agent_context` and the Agents page gain, per session:

| Field | Source |
|---|---|
| `task_id`, `task_title` | Set by a claim or by `session_status_set` |
| `doing` | One line, at most 160 characters, written by the agent |
| `doing_at` | When that line was written, so an old one looks old |
| `activity` | Computed on read: `ended`, `waiting_on_person`, `quiet`, `waiting` or `working` |

`activity` is never stored, so it cannot go stale:

- `ended`: its agent closed it, whatever status it gave.
- `waiting_on_person`: the session has an open question with `blocks = "all"`
  (from slice 2 on), also while it is silent.
- `quiet`: not seen within the live window. A session the hub marked
  `abandoned` for silence reads the same, because it can still come back.
- `waiting`: its harness set the session's status to `waiting`.
- `working`: everything else. It means "seen recently", not "making progress".

**Linking a claim.** `task_claim` takes an optional `session_id`, which must be
the caller's own open session; another session is refused before anything is
written. A linked claim answers `session_linked: true`. Without `session_id` the
claim works as before. The hub does not infer the session, not even when the
agent has only one: the caller may be a second session that never registered.
Releasing or finishing the task leaves the link as history; the next
claim replaces it and clears the old task's `doing` line.

A new `coordination_manage` action, `session_status_set`, takes `session_id`
and at least one of `task_id` and `doing`. An empty `doing` clears it. The line
is redacted like other free text, text-direction overrides are refused, and a
session that has one carries the untrusted marker.

A harness hook can do the linking without the agent's help.
`POST /api/inbox/session` already accepts `task_id`, so a hook that sees a
successful `task_claim` can report it for the right session.

## Slice 2: ask and keep working

Five `coordination_manage` actions:

| Action | Who | What |
|---|---|---|
| `question_ask` | An agent, from its own session | File a question |
| `question_list` | Anyone in the organization | Open questions, or one task's or session's |
| `question_take_default` | The asking agent | Take the default once its time has passed |
| `question_withdraw` | The asking agent, a person | Close a question that no longer matters |
| `question_answer` | A verified person | Choose an option or write an answer |

A question has:

| Field | Rule |
|---|---|
| `question` | Required, at most 300 characters |
| `why` | Required, at most 600 characters: why it matters, in plain words |
| `options` | 0 to 4 of `{key, label, effect?}`; with none, the answer is free text |
| `recommended` | An option key |
| `blocks` | `nothing`, `part` or `all` of the asker's work |
| `minutes` | Estimated effort for the person, 1 to 480 |
| `needs_go` | The step after the answer needs a person's go; forbids a default |
| `default_option`, `default_after` | Both or neither: what the agent will do, and when, from 15 minutes to 30 days ahead |
| `task_id`, `session_id` | The work it belongs to |

**States.** `open`, then exactly one of `answered`, `defaulted` or `withdrawn`.
The first change wins. A later one gets a conflict that names the final state,
so a person who answers just after a default is told so.

**Defaults.** The hub runs no timer. When `default_after` has passed, the
asking agent calls `question_take_default`; the question moves to `defaulted`
and the reply names the option. Before that time the call is refused. Until the
agent makes it, the person can still answer. The default is recorded as the agent's choice, never
as the person's.

**Delivery.** An answer is sent through the existing mailbox in the same
transaction:

1. to the asking session, while it is open;
2. otherwise to the agent that holds the task now;
3. otherwise to the asking agent.

Agents are found by id, so an answer follows a rename. If the asker no longer
exists and nobody holds the task, the answer is stored, nothing is mailed, and the
reply says so in `not_delivered`.

It arrives as an `inform` message from `hub-questions`, with the question id,
and says that an answer approves nothing: a gated call still needs its own
approval. Existing mail hooks and wake grants apply unchanged; an answer wakes
nobody without a grant. An answer too long for one message is cut in the mail,
which then points to `question_list` for the whole of it.

**Retention.** `messages_days` also covers questions, counted from when they
closed. An open question is never pruned.

**Limits.** At most 5 open questions per session and 20 per agent. Past that,
`question_ask` is refused and lists the open ones, so the agent must group or
withdraw.

## Slice 3: the Needs-you queue

`question_list` answers for questions only. A read tool action, `needs_you`,
combines four sources for a verified person:

1. pending approvals the caller may approve, by the checks `approval_resolve`
   makes (it decides again when the person acts). A person whose profile has no
   `approval_resolve` gets a total of 0. The list does not read the policy
   file: a policy that denies `approval_resolve` refuses the decision, not the
   row;
2. open questions;
3. tasks whose `next_owner` is that person, or whose lane is `operator-only`,
   and that are not finished, parked or archived;
4. pending work proposals (`plans`) in the caller's organization, for a caller
   who may decide them (`work_proposal_decide`: verified human authority and a
   profile that allows the action). Callers who cannot decide work proposals
   get a total of 0.

Order: what blocks all of an agent's work, then part of it, then the rest;
inside each group, oldest first. Each row has a kind, a title, why it matters,
a recommendation when there is one, what it blocks, minutes, age and a link.
A missing field is shown as missing, never filled in by the hub. Each source
returns its own total, and a source that fails is named, so a short list is
never mistaken for an empty one. `limit` (50 by default, 200 at most) cuts the
rows of each source, never its total.

The queue goes at the top of the existing Approvals page, which is renamed
**Needs you**. Its address stays `/ui/app/approvals`, so old links work.
Questions are answered in place, with the recommendation marked but not chosen.
An approval row only links to the approval, which keeps its card and its own
buttons; one click never covers two of them. Another agent's words are shown
with their text direction isolated. When nobody could be told of an answer, the
page says so.

Who may decide is the rule of `approval_resolve`, in the browser too: in an
organization other than the default one, a person whose role is in its
`approval_roles` and whose profile allows the tool. A new organization's owner
has such a profile (`approver`) from the start; another role that is added to
`approval_roles` does not yet ([organization settings](organization.md#organization-settings)). The approval's own page says
beforehand why a person may not approve it. A person whose access is read only
(an auditor, or an owner of a suspended organization) or whose profile leaves
out the queue reads the approvals below it and is told that nothing waits for
them. The page stops asking after such a refusal, so a role or profile that is
widened later shows after a reload.

The page keeps one live stream, which names the approval, question and task
events it needs (`/api/events/stream?channels=…`), and the polling fallback.
A trailing `*` makes a name a prefix there, as in `event_log_query`.
Task events refresh the queue at most every 15 seconds.

## Slice 4: approvals that explain themselves

`ApprovalRow.display` already carries display-only detail for some tools. A
pending approval now adds two parts to it, on the list (`approval_pending`) and
on the approval's own page:

- `effect`: what the call would change now, for a gated tool whose arguments
  are only an id. `task_delete` is the first: the title and status of the task
  and the number of subtasks that would go with it, counted by the walk the
  delete itself uses. A task that is gone, or is another organization's, is
  shown as "not found".
- `requester`: the live sessions of the agent that asked, each with its task
  and its `doing` line, marked untrusted and shown as the agent's own words.
  They are found by the agent id the approval recorded, never by label. The
  approval does not record which session asked, so the page says how many there
  are and never picks one. An approval without a recorded agent id has no such
  part.

Whoever may read an approval in their organization sees both parts, because
they explain what is being approved. That includes a custom profile with
`approval_pending` but without `task_list` or `session_list`.

The approval still binds the payload alone. Neither part is stored or compared,
and both are read when the page loads, so they can change before the decision.
A part that cannot be read says so and does not hide the approval. The code
that decides or uses an approval reads the row without them.

## Measuring it

From the ledger, per week: the median time from question to answer, how many
questions were answered, defaulted and withdrawn, and how many open sessions
name a task. After two weeks of use, keep, change or drop each slice.

Starting point, one hub, 25 newest sessions: none named a task. Of 140 open
tasks, 2 said what they were waiting on.

## Not in this epic

Phone and desktop notifications, quiet hours, a "since you were away" page,
grouped approvals, a level of involvement per mission, claims by a person on
files, and takeover by a backup agent. Each builds on the records above.
