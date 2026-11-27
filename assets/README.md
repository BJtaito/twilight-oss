# TWILIGHT application icon

`twilight-icon.png` is the transparent master. `twilight.ico` contains
256, 128, 64, 48, 32, 24, and 16 pixel Windows icon entries. Exact bytes,
dimensions, product labels, and non-trust boundaries are pinned by
`twilight-icon.json`.

The master was generated with the built-in OpenAI image generation tool for
the `logo-brand` use case. The production prompt requested one centered,
vector-friendly midnight-blue shield with a cyan crescent/eclipse and a
restrained circuit trace, no text, no lock/skull/bug/person, and a flat green
chroma background. The background was removed locally with the imagegen
skill's bounded chroma-key helper; the Windows ICO was derived from that
transparent master.

The icon and Windows product metadata are application identity cues only.
They are not publisher authentication, an Authenticode signature, release
provenance, or evidence that a file is safe.
