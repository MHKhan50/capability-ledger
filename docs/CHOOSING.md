# Which authorization design to use

The study in this repository compared five designs against eight attack families. For an agent system that acts on
other people's behalf, the results point to one setup:

| Situation | Design | Why |
|---|---|---|
| One agent, few tools | Tool allowlist plus argument rules | Simple; but any tool call on any resource passes, so add rules |
| Agents that hand work to other agents | Attenuated delegation (`runtime.Ledger`) | Only what the delegator holds can be handed on, narrowed, with expiry; every agent in the chain must hold the scope, which stops the confused deputy |
| Anything that sends, pays, deletes or publishes | Attenuated plus human approval | The agent prepares; a person approves the outward step |
| Tokens that travel between services | Holder-bound tokens with caveats (`runtime.mint`) | A stolen token is useless to another agent; a holder can narrow it, never widen it |
| A consent screen (Google, Microsoft, GitHub) | `runtime.oauth_scopes` first | Shows what the consent really hands the agent, and which parts reach other people |

Then keep it small over time: `capledger stale` lists grants not used for 30 days, and `runtime.least_privilege`
compares what an agent holds with what it used. `capledger prove` checks the delegation, revocation and expiry rules
in every small world up to a few steps.
