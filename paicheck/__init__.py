"""paicheck: an afternoon-sized security self-check for privately run AI.

Checks the self-hosted AI stack on a machine you own:
  * services  - are model servers, chat UIs, vector databases or notebooks
                reachable beyond this machine, and do they answer without a login?
  * models    - are model files in formats that can run code when loaded,
                and do pickle-based files import dangerous functions?
  * agents    - do MCP / agent configurations give tools too much access,
                pull unpinned packages, or store secrets in plain text?
  * baseline  - save a snapshot and later report what changed silently.

Only scan systems you own or are authorised to test.
"""

__version__ = "0.1.0"
