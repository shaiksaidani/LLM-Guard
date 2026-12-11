# Firewall Access Control (RBAC, Rate Limit, Input Hygiene)

Owner: Anuj. Files live in `backend/firewall/`.

## Modules

| File | Purpose |
|---|---|
| `rbac.py` | Roles (admin, user, guest) and their policies |
| `rate_limiter.py` | Per-user sliding-window rate limiter |
| `normalizer.py` | NFKC normalization, zero-width stripping, control-char and repeat checks |
| `access_control.py` | `AccessControl.check()` combines all of the above |

## Role policies

| Role | Max prompt length | Requests per minute | FLAG treated as BLOCK |
|---|---|---|---|
| admin | 8000 | 120 | No |
| user | 4000 | 30 | No |
| guest | 1000 | 5 | Yes |

Unknown roles are denied (fail-closed). No role bypasses the content rules.

## Usage

```python
from backend.firewall.access_control import access_control

decision = access_control.check(prompt, user_id="u1", role="user")
if not decision.allowed:
    print(decision.rule_id, decision.reason)
```

## Check order

1. Role is known (`FW-RBAC-001`)
2. Rate limit (`FW-RATE-001`)
3. Prompt is a string (`FW-VAL-001`)
4. Role-based length limit (`FW-RBAC-002`)
5. No control characters (`FW-VAL-002`)
6. No long repeated-character runs (`FW-VAL-003`)

## Limitations

- The rate limiter is in-memory, so it resets when the server restarts.
- The role must come from authentication, never from client input.


## Pipeline integration

`SecurityPipeline.analyze_prompt()` now accepts an optional `role` argument.
When `role` is given, access control runs first, before DLP, the firewall rules
and the AI classifier. When `role` is `None`, the old behaviour is kept.

Order of checks:

1. Type and empty check
2. Access control (role, rate limit, role-based length, control characters)
3. DLP masking
4. Prompt normalization (unicode and zero-width characters), used for screening only
5. Firewall rules engine (guest treats FLAG as BLOCK)
6. AI jailbreak classifier

### API example

```json
POST /api/v1/chat
{
  "prompt": "What is Python?",
  "user_id": "u1",
  "role": "user"
}
```

Access-control denials return `status: "blocked"` with
`detection_category: "ACCESS_CONTROL"` and one of these rule ids:

| Rule id | Meaning |
|---|---|
| `FW-RBAC-001` | Unknown role |
| `FW-RATE-001` | Rate limit exceeded |
| `FW-RBAC-002` | Prompt too long for the role |
| `FW-VAL-002` | Control characters in prompt |
| `FW-VAL-003` | Excessive repeated characters |

### Integration notes

- `role` is currently sent by the client. In production it must come from authentication.
- The firewall engine caps prompts at 4000 characters, so the admin limit of 8000 is not reachable yet.