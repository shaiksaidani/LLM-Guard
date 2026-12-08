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