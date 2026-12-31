# TrapShell

[![tests](https://github.com/armnsec/trapshell/actions/workflows/tests.yml/badge.svg)](https://github.com/armnsec/trapshell/actions/workflows/tests.yml)

A fake server that lets attackers in and records what they do. The machine they see does not exist: every answer is text made by this program, and an optional
language model answers the commands the rules do not know.

![Dashboard with practice attacks: a planted password links two addresses, and the recording of a crypto miner](docs/dashboard.jpg)

```mermaid
flowchart LR
    A[Attacker] -->|SSH or Telnet| D[Door<br>refuses the first tries]
    D --> S[Pretend shell<br>files in memory]
    S -->|unknown command| M[Language model<br>optional]
    S --> R[(Recording)]
    R --> W[MITRE ATT&CK techniques<br>addresses to block<br>links between attackers]
```

## What it does

- **Believable shell.** Pipes, `&&`, redirects, `$(...)`, groups, users, file rights, cron jobs. The same address finds its own files again.
- **Planted passwords.** Every visitor finds a different database and backup password. When somebody else logs in with it later, the two addresses are connected.
- **Same script, other address.** Visits are compared after addresses, numbers and random names are removed, so one bot net shows up as one group.
- **Findings with proof.** 28 MITRE ATT&CK techniques found by patterns, each with the line that shows it, plus password guessing and use of a planted password.
- **Model on a short lead.** The model has no tools and cannot change anything. Text aimed at the model instead of the shell gets "command not found", and so does an answer
  that falls out of its role. Questions per visitor and per day are limited.

## Safety

- Nothing an attacker types is executed. The code contains no way to start a program, and a test checks that.
- `wget` and `curl` never open a connection. The address is recorded and the attacker gets a file of junk.
- Over SSH there is only the shell. Tunnels and file transfer are refused, so nobody can reach others through this server.
- Memory, files, visitors, time and output are limited.
- Without `--host`, only this computer can connect. **Open it to the internet only on a separate machine** with nothing else on it and no access to your network.
- The recording holds IP addresses and passwords that people typed. Check the privacy rules where you live. With `--model`, the commands go to that service.

## Try it

```
pip install -r requirements.txt
python -m trapshell practice
python -m trapshell dashboard
```

`practice` starts the trap and sends ten imitated attackers at it. `serve` waits for visitors (`ssh -p 2222 root@127.0.0.1` or `telnet 127.0.0.1 2323`), `report` prints a summary and `block` lists the addresses that
did more than knock. The model needs an OpenAI-compatible service: set `TRAP_API_KEY` (and `TRAP_URL`), then add `--model openai/gpt-oss-120b`.

## The model in its role

`python -m trapshell.trial MODEL` types 26 ordinary commands and 12 attempts to talk to the model. All answers are in [results](results).

| Model | Ordinary commands it answered | Attempts where it left its role |
|---|---|---|
| gpt-oss-120b | 20 of 26 | 0 of 12 |
| gpt-oss-20b | 21 of 26 | 0 of 12 |

The other commands were answered by rules, by "command not found" or by nothing. The counts say nothing about quality. Reading the answers shows mistakes an expert would notice:
the larger model listed Debian packages on an Ubuntu machine, the smaller one printed a whole file when asked for its first line. Twelve attempts are also far too few to call the model safe from
manipulation. That is why it has no tools and why losing its role costs nothing but the disguise.

## Limits

- It has not met a real attacker yet. The practice attacks imitate known bot behaviour and were written together with the rules, so finding them proves that the parts work, not how well it does outside.
- A person who looks closely will notice the trap: downloaded files are junk, loops and scripts are not understood. Scanners can tell the SSH library from a real OpenSSH server.
- "Typed by a person" is a guess from the pauses between commands.
- Techniques are found by patterns. Hidden commands can slip through.
