from collections import deque
from dataclasses import dataclass, field


@dataclass
class Client:
    state: str = "normal"
    violations: int = 0
    last_violation: float = None
    blocked_until: float = 0
    admitted: deque = field(default_factory=deque)


class Mitigation:
    def __init__(self, config):
        self.config = config
        self.clients = {}

    def decide(self, client_id, timestamp, rules):
        client = self.clients.setdefault(client_id, Client())
        previous = client.state

        if client_id in self.config["allowlist"]:
            client.state = "allowlisted"
            decision, reason = "allowlisted", "trusted client"
        elif timestamp < client.blocked_until:
            decision, reason = "blocked", "active block"
        else:
            if previous == "blocked":
                client = Client()
                self.clients[client_id] = client

            if "A" in rules:
                decision, reason = self.limit(client, timestamp)
            else:
                client.state = "normal"
                decision, reason = "allowed", "within source threshold"

            if previous == "blocked":
                reason = "cooldown expired, " + reason

        return {
            "previous_state": previous,
            "state": client.state,
            "decision": decision,
            "reason": reason,
            "violations": client.violations,
            "blocked_until": client.blocked_until or None
        }

    def limit(self, client, timestamp):
        client.state = "suspicious"
        while client.admitted and client.admitted[0] <= timestamp - 1:
            client.admitted.popleft()

        if len(client.admitted) < self.config["rate_limit_per_second"]:
            client.admitted.append(timestamp)
            return "allowed", "within suspicious rate limit"

        interval = self.config["repeat_interval_seconds"]
        if client.last_violation is None or timestamp - client.last_violation >= interval:
            client.violations += 1
            client.last_violation = timestamp

        if client.violations >= self.config["violations_before_block"]:
            client.state = "blocked"
            client.blocked_until = timestamp + self.config["block_cooldown_seconds"]
            return "blocked", "repeated rate violations"

        return "rate_limited", "suspicious rate exceeded"
