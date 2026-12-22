- Parking an approval can enqueue a notify-only notice with the tool
  name and a link to `/ui/approvals/{id}`. It is off unless
  `approval_notify` is set, a failed enqueue leaves the approval pending,
  and the notice never includes the payload (task #2724).
