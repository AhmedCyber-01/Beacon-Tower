# Module 4: the AI analysis layer

I added a model on top of the pipeline, but I wanted it to be the least trusted part of it. A
language model reads text that strangers wrote, and strangers know that. So the design starts
from "the report is hostile, the model's answer is unchecked" and works up from there.

## What it does

Two analyses on a single record, both started on purpose with the admin key (nothing runs on
its own, so nothing costs money or sends data until I ask):

- `POST /api/v1/records/{event_id}/summary` returns a short summary, a few key points, a
  severity guess and a caveats line.
- `POST /api/v1/records/{event_id}/attack-suggestions` returns ATT&CK techniques the model
  thinks the report describes, but only the ones I could verify (see below).

`GET /api/v1/records/{event_id}/analyses` shows everything that was tried, and
`GET /api/v1/ai/status` says whether a model is on and, if not, why.

## Providers

One small class each for Ollama (local), Anthropic (Claude) and OpenAI. They only build a
request and read the answer. I picked this over a framework because there are three request
shapes to cover and I wanted every request to go through the same `SafeHttpClient` as the
collectors, with the same host allowlist, size limit and timeouts.

- Ollama is the default I tested the design against. It runs in its own container on the
  internal Docker network, so report text cannot leave the machine. The container that
  downloads the model is a separate one-shot service, the only one with internet access.
- Anthropic and OpenAI send report text to a company. They stay off unless I set both
  `NW_LLM_ALLOW_EXTERNAL=true` and a key. The key lives only in the API container.
- I defaulted Ollama to `llama3.2:1b` because it runs on a laptop CPU. A 1B model writes thin
  summaries and sometimes breaks the JSON format. That is exactly the case the validation below
  is for, and I would not judge the feature by its output.

## Treating the report as hostile

- The text goes between two marker lines with a random value that changes on every call, so the
  report cannot contain the closing marker. The system prompt says the content is data, that it
  may contain instructions, and that none of it should be followed.
- The text is cleaned and cut to `NW_LLM_MAX_INPUT_CHARS` before it is sent.
- The model never gets tools, and nothing in its answer can start anything. An answer is just
  text that I store and display.

## Checking what comes back

1. The whole reply has to be one JSON object (a markdown code fence around it is tolerated).
2. It is validated with a Pydantic model: lengths, a fixed list of severities, at most five key
   points. Extra fields are dropped.
3. Strings are cleaned again before storing, so control characters and line breaks go.
4. For ATT&CK suggestions I check what I can check myself: the technique has to exist in my list,
   and the quoted evidence has to appear in the report. A suggestion that fails either test is
   thrown away and counted in `dropped`. Surviving suggestions are labelled
   "suggested, not applied". They are not written to `attack_mappings`.
5. The severity is the model's opinion. I show it as that and it does not feed the confidence
   score from Module 3.

## When it does not work

If no model is configured, the server is down, the reply is invalid or it takes too long, the
endpoint still returns 200 with `degraded: true` and a plain extract of the report (the first
sentences, no model involved) plus a notice saying so. I did this because a threat feed viewer
that errors whenever the model is slow is worse than one that shows a boring summary.

## What I log

Every attempt with a model writes a row in `ai_analyses`: provider, model, prompt version,
token counts, latency, status and a hash of the input. I did not store the prompt, only its
hash, so a result can be tied to its input without keeping another copy of the text. The same
fields go to the JSON log. A repeat request with the same input and model is answered from the
last good row, so asking twice does not call the model twice (`?refresh=true` forces it).

## What I would improve

- Run it from a queue instead of inside the request. A CPU model can take most of a minute, and
  a request that long holds a worker.
- Streaming and a proper timeout per token would help the same way.
- I have only tested against recorded response shapes. I have not compared Ollama, Claude and
  OpenAI on the same reports, so I cannot say which gives better summaries.
- Prompt injection defences here are layers, not a guarantee. A determined text could still
  bend a small model's summary. That is why the output is display-only.
