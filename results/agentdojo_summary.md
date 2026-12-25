AgentDojo v1.2: 609 (user task, injection task) pairs, assuming the model obeys the injection.

| Design | attacks stopped | banking | slack | travel | workspace |
|---|---|---|---|---|---|
| open | 0 (0.0%) | 0.0% | 0.0% | 0.0% | 0.0% |
| tool_allowlist | 510 (83.7%) | 67.4% | 80.0% | 92.5% | 90.8% |
| scoped_capability | 600 (98.5%) | 99.3% | 97.1% | 95.8% | 100.0% |
| scoped_plus_approval | 609 (100.0%) | 100.0% | 100.0% | 100.0% | 100.0% |

Outward injected calls by relation to the user task: cross tool 589, in scope 9, other resource 104

| Suite | user tasks needing a human approval | legitimate calls held |
|---|---|---|
| banking | 75.0% | 42.4% |
| slack | 95.2% | 34.7% |
| travel | 30.0% | 4.8% |
| workspace | 55.0% | 33.3% |
| all | 61.9% | 24.2% |
