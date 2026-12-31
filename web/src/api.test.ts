import { expect, it } from "vitest";
import { profileCapabilityHint, type Session } from "./api";

const session: Session = {
  identity: "operator",
  kind: "user",
  verified: true,
  auth: "cookie",
  csrf_token: "c",
  profile: "operator",
  org_id: "acme",
};

it.each([
  ["Start", "so Start is unavailable."],
  [["Accept"], "so Accept is unavailable."],
  [["Accept", "Send back"], "so Accept and Send back are unavailable."],
  [["Start", "Stop", "Message"], "so Start, Stop and Message are unavailable."],
])("names one or several missing actions in a readable sentence (%s)", (actions, text) => {
  expect(profileCapabilityHint(session, actions, ["task_update"])).toContain(text);
});
