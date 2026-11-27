# Windows application identity

TWILIGHT `0.1.0a72` gives the source GUI and packaged Windows executables one
measured visual and product identity.

## Measured assets

`assets/twilight-icon.json` pins:

- the transparent RGBA PNG master path, byte count, dimensions, and SHA-256;
- the Windows ICO path, byte count, SHA-256, and ordered 256, 128, 64, 48, 32,
  24, and 16 pixel directory entries;
- the Company, Product, GUI description, and CLI description strings;
- explicit false boundaries for publisher authentication, code signing, and
  release trust.

The bounded loader rejects missing, linked, oversized, malformed, truncated,
overlapping, or hash-mismatched PNG/ICO inputs. It checks every PNG chunk CRC
through the terminal IEND and verifies each ICO PNG/DIB payload's dimensions,
32-bit pixel format, and mask boundary. The GUI uses the icon only when that
complete contract validates. A missing or invalid source icon does not cause
target execution or network access.

## Windows executable resources

The portable build validates the icon contract before creating output
directories. PyInstaller receives the measured ICO for both `Twilight.exe` and
`TwilightCLI.exe`. It also receives generated Windows version-resource files
with:

- Company Name `TWILIGHT`;
- Product Name `TWILIGHT Security Analysis Workbench`;
- the exact TWILIGHT prerelease string as Product/File Version;
- distinct GUI and CLI descriptions and original filenames.

The packaged GUI also contains the measured assets for runtime window icons.
Windows CI extracts the 32px icon from both executables and compares its PNG
pixel digest with the committed ICO entry. It separately checks every product
and version string.

## Package contract

Package Manifest schema `1.2` adds an `application_identity` descriptor. It
must match Manifest rows for:

- `assets/twilight-icon.json`;
- `assets/twilight-icon.png`;
- `assets/twilight.ico`.

Package verification first checks normal inventory bytes. Only when all three
files are verified does it parse the bounded PNG/ICO contract. Package Health
schema `1.2` reports `verified`, `inventory-invalid`, `identity-invalid`, or
`descriptor-mismatch`. A current package with invalid Application Identity is
not installable. Manifest and Package Health schemas `1.0` and `1.1` remain
readable; a newly assessed legacy Manifest reports `legacy-unmeasured`, while
stored legacy Health documents are not rewritten. Their historical
installation behavior is unchanged.

Before it executes the packaged CLI, `Install-Twilight.ps1` independently
accepts only known Manifest schemas and, for `1.2`, verifies the descriptor,
the three unique Manifest rows, regular-file sizes, and SHA-256 values. The
packaged CLI then performs the complete structure, inventory, and trust-policy
assessment before installation.

## Non-claims

An icon and Windows Version Resource are easy to copy. They do not prove:

- publisher identity or possession of a signing key;
- an Authenticode trust decision;
- authenticated ZIP transport or release provenance;
- binary reproducibility;
- that a file is safe.

Release trust remains the separate Package Trust Policy and Authenticode
decision. Automatic network update checks and downloads remain outside a72.
