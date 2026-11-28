---
name: web3-audit
description: "Smart-contract audit: forge, slither, echidna, halmos, DeFiHackLabs PoCs."
license: "Original work, no third-party content"
---

# Smart-contract audit

Contracts fail differently from web apps: the damage is a number in a storage
slot, and the proof is a test that moves it. The toolchain is complete in this
image — build, test, fuzz, symbolically execute, lift bytecode — and the corpus
`/opt/defihacklabs` holds one PoC per large DeFi incident.

## Scope

- Contracts inside the task scope: the provided source tree, or the addresses
  the operator named.
- A fork test against mainnet reads state but spends nothing; a broadcast
  deployment (`forge script … --broadcast`) spends gas — the operator decides.
- Fork tests need an RPC endpoint (`--fork-url`); without one, run local.

## Order

### 1. Read the project before touching a tool

```bash
ls -R /app/sources/<name> | head -50
cat foundry.toml hardhat.config.* 2>/dev/null
rg -n "function |modifier |onlyOwner|delegatecall|assembly|selfdestruct" --type sol /app/sources/<name>
```

Write down: the entry points a non-owner reaches, the state they can move, the
oracles the protocol trusts. A finding needs an invariant broken, not a pattern
matched.

### 2. Build and let the analyzers speak first

```bash
cd /app/sources/<name>
forge build
slither . --json slither.json          # never only the console: the JSON has the paths
forge test -vvv                        # existing suite, if any
```

`slither` output is a lead list, not a finding list: reentrancy prints on every
external call, including guarded ones. Take only hits whose path reaches a state
change in your invariant.

### 3. Test the invariant, do not describe it

Foundry test in the run directory (`/tmp` is cheap, the run directory is
recorded):

```solidity
function test_profit_from_two_calls() public {
    uint256 before = token.balanceOf(address(this));
    vm.startPrank(attacker);
    protocol.deposit(1 ether);
    protocol.withdraw(1 ether + 1);      // one wei more than deposited
    vm.stopPrank();
    assertGt(token.balanceOf(address(this)), before);
}
```

```bash
forge test --match-test test_profit -vvvv
```

A test that passes on the unpatched code and fails on the fix (or the reverse) is
the proof. Keep the numbers in the test output — they are the impact.

### 4. Fuzz and symbolically execute the risky path

```bash
echidna . --contract PropContract --test-mode assertion --seq-len 100
medusa fuzz --target-contracts Protocol
halmos --contract ProtocolTest --function check_invariant
```

- `echidna`/`medusa` find the *sequence* that breaks an assertion; the shrunk
  sequence is the reproduction, take it as it is.
- `halmos` proves or refutes one function path — use it on a concrete suspect,
  not on the whole contract (slow).
- Lift a deployed, unverified contract with `heimdall decompile -b <bytecode>`
  and read the reconstructed control flow.

### 5. Learn the pattern from a real incident

```bash
ls /opt/defihacklabs/src/test | head
rg -l "flashLoan|skim|permit" /opt/defihacklabs/src/test | head -20
sed -n 1,120p /opt/defihacklabs/src/test/<match>.sol
```

The corpus is test-code, not installable source: it shows how a fork test is
built (fork block, attacker contract, profit assertion). Copy the *shape*, not
the numbers.

## Recording

- Contract, function, parameter as assets (endpoint/service); the invariant as a
  fact with source `inference`.
- Finding only with the failing test (or the shrunk sequence) in the output; the
  affected function and the measurable profit in the description.
- Missing verification is `suspect` in TodoWrite, not a finding.

## Traps

- `slither` needs a compilable project; a partial source tree fails at
  `crytic-compile`. Compile through `forge` first (`--compile-force-framework
  foundry`).
- `solc-select` exists on amd64 only; on arm64 compile through `forge`, which
  fetches its own native solc.
- A fork test pinned to a block is reproducible only at that block — write the
  block number into the finding.
- Do not leave `anvil` running; it binds a port and the next run of a task that
  expects a free port fails.
