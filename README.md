# LLM Guardrail Gate

People paste things into prompts without thinking. An email here, a
customer phone number there, sometimes even an API key while asking
why their code fails. Once that text goes to a model, you cannot take
it back.

I built a small gate that checks the prompt first. It looks for
emails, phone numbers, and API-key shapes. Then it makes one of
three calls: allow it, hide the private parts and let it through, or
block it completely.

> **Current status:** Version 1 is plain Python pattern matching, no
> third-party dependencies and no model. The sample prompts in
> `data/` are fictional, and the key in them is fake.

## Live demo

Try it in the browser:
https://venkataratish.github.io/projects/llm-guardrail-gate/

Pick a sample prompt, edit it, and run the gate. Try pasting an email
into the clean sample and watch the decision change.

## How it works

```text
prompt text
  -> scan: emails, phone numbers, API-key shapes
     (sk-..., ghp_..., AKIA..., api_key = "..." assignments)
  -> decide: allow / redact / block
     a key always blocks, even if the rest only needs redacting
  -> audit log: what was found and what happened,
     with values masked so the log itself is safe to keep
```

The hard part was not finding things. It was not flagging normal
text. An order number and a date should pass clean. A phone number
needs real separators before I trust it. There is a test for that.

## Run it

Python 3.11 or newer. No third-party dependencies.

```bash
PYTHONPATH=src python -m llm_guardrail_gate
```

On the fictional samples it prints 2 allowed, 3 redacted, 1 blocked.
You can also scan your own text:

```bash
PYTHONPATH=src python -m llm_guardrail_gate "mail me at a@example.com"
```

## Run tests

```bash
python -m unittest discover -s tests -v
```

15 tests cover emails, phone formats, key shapes, password
assignments, block beating redact, order numbers passing clean, and
the audit log never showing a full secret. CI runs the same suite on
every push.

## What does not work yet

- Patterns only. A key split across lines, or written in words, gets
  through. This is a first check, not full coverage.
- No names, addresses, or card numbers yet. Those need more care
  than a regex, because false alarms annoy people fast.
- Phone rules are US-shaped. Other countries will slip past.
- It checks the prompt going in. Checking model output is next.

Next step for me: run the same gate on model replies, so a leaked
email in the answer gets caught too.

## Project structure

```text
data/sample_prompts.json          Fictional prompts, one per decision
demo/index.html                   Browser demo, same rules in JavaScript
src/llm_guardrail_gate/           Scanner, decisions, audit log, CLI
tests/test_gate.py                15 unit tests
```
