# Keep credentials in Locksmith

In [journey 2](02-http-service.md) the service's credentials sat in the
daemon's environment. This journey keeps them out of the environment
instead, in one of two places:

- **Locksmith's sealed store.** You hand Locksmith a value once. It
  encrypts the value with a sealing key, stores it in its database and
  never shows it again.
- **1Password.** You give Locksmith an `op://` reference. The daemon reads
  it with the 1Password CLI at startup, when the selection changes and when
  you run `locksmith op refresh`, never per request.

Start from journey 1 with the operator credential and configuration
written, and the daemon stopped.

## Create a sealing key

The sealed store needs a 32-byte key, base64-encoded. Generate one and keep a
backup: without it, sealed values cannot be read, even from a database
backup.

<!-- uat:step sealing-key -->
```sh
umask 077
openssl rand -base64 32 > "$LOCKSMITH_HOME/credential-sealing.key"
```

In production, keep the key in your secret manager or systemd credentials
rather than a file next to the database.

## Start the daemon with the key

Pass the key in `LOCKSMITH_CREDENTIAL_SEALING_KEY`. Run the reference
service from journey 2 as well, if it is not already running:

<!-- uat:step service bg -->
```sh
python3 "$LOCKSMITH_SRC/examples/http-account-service.py" --port "$REFERENCE_PORT"
```

<!-- uat:step start bg -->
```sh
LOCKSMITH_CREDENTIAL_SEALING_KEY="$(cat "$LOCKSMITH_HOME/credential-sealing.key")" \
  locksmithd --config "$LOCKSMITH_HOME/config.yaml"
```

![The sealed store is mounted](img/03-credential-custody/start.svg)

The startup log shows the stored-credential routes are mounted. Without the
key it says they are not.

## Register the service and two agents

The connection's `--auth` names the shape of the credential. Each agent's
actual account comes from its own selection below:

<!-- uat:step register -->
```sh
locksmith tool put accounts --upstream "http://127.0.0.1:$REFERENCE_PORT" \
  --auth bearer=ACCOUNTS_TOKEN --egress direct > /dev/null
for agent in billing-bot reporting-bot; do
  locksmith --format json agent register --name "$agent" --allowlist accounts \
    > "$LOCKSMITH_HOME/$agent.json"
done
export BILLING_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/billing-bot.json")"
export BILLING_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/billing-bot.json")"
export REPORTING_BOT_ID="$(jq -r .public_id "$LOCKSMITH_HOME/reporting-bot.json")"
export REPORTING_BOT_TOKEN="$(jq -r .token "$LOCKSMITH_HOME/reporting-bot.json")"
locksmith agent list
```

![Two agents, both allowed to use accounts](img/03-credential-custody/register.svg)

## Seal a credential for an agent

Pipe the value into `set-credential --stored-bearer-stdin`. It never appears
on the command line, in shell history or in process listings. Here the value
is the reference service's synthetic account X; for a real service, pipe it
from your secret manager:

<!-- uat:step seal -->
```sh
printf '%s' 'synthetic-private-account-x' \
  | locksmith agent set-credential "$BILLING_BOT_ID" accounts --stored-bearer-stdin
locksmith agent credentials list "$BILLING_BOT_ID"
```

![Locksmith returns a reference, never the value](img/03-credential-custody/seal.svg)

The agent calls as before:

<!-- uat:step call -->
```sh
curl -fsS -H "Authorization: Bearer $BILLING_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/accounts/check"; echo
```

Stop the daemon and start it again with the same key (rerun the start
command above). The sealed value survives in the database:

<!-- uat:step call-after-restart -->
```sh
curl -fsS -H "Authorization: Bearer $BILLING_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/accounts/check"; echo
```

To replace the value, run `set-credential --stored-bearer-stdin` again.
Values nothing refers to any more are removed by the credential-store
sweeper after a grace period.

## Select a 1Password reference

Locksmith reads `op://` references with the 1Password CLI, so install the
[1Password CLI](../operator/1password-setup.md) on the daemon's host. The
daemon has no person to sign `op` in, so give it a service account. [Create a
read-only service account](../operator/1password-setup.md#daemon) on the vault
that holds the credentials. Put its
token in the daemon's `EnvironmentFile`, a file only the daemon's user can
read (mode 0600). If you start `locksmithd` from a shell as in this journey,
stop it, export the variable in that shell and start it again instead:

```text
OP_SERVICE_ACCOUNT_TOKEN=ops_...
```

The daemon passes `OP_*` variables on to `op`, so `op` signs in with that
token. Restart the daemon after you change the file.

Select a reference for an agent with `--op-bearer`. For a header other than
`Authorization`, use `--op-header <Header-Name>:<reference>` instead:

<!-- uat:step op-select -->
```sh
locksmith agent set-credential "$REPORTING_BOT_ID" accounts \
  --op-bearer op://Agents/accounts-y/credential
locksmith agent credentials list "$REPORTING_BOT_ID"
```

![The selection stores only the op:// reference](img/03-credential-custody/op-select.svg)

The daemon read the reference when you saved it. Calls use the cached value:

<!-- uat:step op-call -->
```sh
curl -fsS -H "Authorization: Bearer $REPORTING_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/accounts/check"; echo
```

`set-credential` refuses a reference that does not start with `op://` and
exits 64 before it contacts the daemon. It stores a well-formed reference even
if `op` cannot resolve it yet. The command then prints the selection, reports
the credential as degraded and exits 1. Calls answer
`503 credential_unresolved` and nothing reaches the service. Fix the item or
the service account, then run `locksmith op refresh` as shown below.

## Pick up a changed secret

The daemon never re-reads a value it already holds, so a changed item does
not reach your agents by itself. After you change the item in 1Password, tell
Locksmith with the operator token:

<!-- uat:step op-refresh -->
```sh
locksmith op refresh --reference op://Agents/accounts-y/credential
```

![The refresh reports the reference, never the value](img/03-credential-custody/op-refresh.svg)

The command prints each reference with its outcome and never a value. Without
`--reference` it re-reads every reference in use. The next call uses the new
value, with no daemon restart:

<!-- uat:step op-call-refreshed -->
```sh
curl -fsS -H "Authorization: Bearer $REPORTING_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/accounts/check"; echo
```

If `op` cannot read the reference, the command exits 1. When Locksmith holds a
value, the outcome is `failed_kept_previous` and it keeps serving that last
good value. With nothing cached the outcome is `failed` and the credential
stays degraded. Either way Locksmith logs one `op_refresh_failed` entry that
names the reference in `fields`. Read it as in
[journey 7](07-audit-and-monitor.md#read-the-operational-log), with
`level=warn&component=config` added to the query. A rate-limited or
unreachable 1Password is a temporary failure. Wait, then run the command again,
and do not call it in a loop.

The same refresh works for a credential that was degraded at startup because
`op` was unavailable. Once `op` can read the reference, `locksmith op refresh`
restores it without a restart.

## When the key is missing

If the daemon starts without its sealing key, it cannot unseal stored
values. Calls that select one fail closed with `503 credential_unresolved`,
rather than reaching the service unauthenticated. To see this, stop the
daemon and start it without the key:

<!-- uat:step start-without-key bg -->
```sh
locksmithd --config "$LOCKSMITH_HOME/config.yaml"
```

<!-- uat:step no-key-call -->
```sh
curl -sS -w '\nHTTP %{http_code}\n' -H "Authorization: Bearer $BILLING_BOT_TOKEN" \
  "http://127.0.0.1:$LOCKSMITH_PORT/api/accounts/check"
```

![Fail closed without the sealing key](img/03-credential-custody/no-key-call.svg)

Start it again with the key and the agent works.

Next: enrol agents with bootstrap tokens and mTLS.
