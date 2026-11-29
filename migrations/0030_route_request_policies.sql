-- AGENT-412: route-level request policy (allow and deny rules), one per
-- HTTP tool or model route. Its own table so route PUT, which rewrites the
-- whole registrations row, never touches it (spec Choices C3, C11); the
-- cascade removes it only when the route itself is deleted.
CREATE TABLE route_request_policies (
    registration TEXT PRIMARY KEY REFERENCES registrations(name) ON DELETE CASCADE,
    policy TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- A policy only applies to an HTTP route (/api/<route>/...). Refuse turning
-- a route that holds one into any other protocol, so a policy never sits
-- unenforced on a native route; the operator clears it first (C11).
CREATE TRIGGER registration_protocol_change_request_policy
BEFORE UPDATE OF protocol ON registrations
WHEN NEW.protocol != 'http'
  AND EXISTS (SELECT 1 FROM route_request_policies WHERE registration = OLD.name)
BEGIN
    SELECT RAISE(ABORT, 'request_policy_present');
END;
