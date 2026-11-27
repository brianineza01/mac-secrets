# TODO

## Bring back hidden options in multi-key paste mode

Pasting several `KEY=value` lines into the Add secret dialog switches it to
multi-key mode. Two options from the single-secret form are hidden there for
now:

- **Generate randomly**: creates a random value (choose length and character
  set) instead of typing one, for things like a new database password. In
  multi-key mode it would need a per-row "generate" choice.
- **Skip the plaintext hint**: normally the first 3 characters of a value are
  stored so the list can show them masked (`sk-•••`) and you can tell secrets
  apart. This switch turns that off. Pasted batches currently always keep
  hints; it could become a batch-wide or per-row switch.
