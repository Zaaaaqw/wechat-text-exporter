# Access profile: 4.1.13.63

The 4.1.13.63 adapter uses the following fixed, non-secret WCDB profile data:

- marker (ASCII): `com.Tencent.WCDB.Config.Cipher`
- marker size: `30`
- cipher object offset: `0x88`
- repeating XOR mask (hex):
  `d2c7442458020000004889442450488b450048844c2448488944254048584c24`
- XOR mask SHA-256:
  `41cee3f9f8bb664d42d63c30917a195d06896d7709dac2ed900fbc26c8a84659`

The parser accepts only canonical user-mode pointers, requires every descriptor
and value range to be contained in an enumerated readable region, caps encoded
values at 1024 bytes, and recognizes only `x'<hex>'` literals containing 64 to
192 hexadecimal characters. Only decoded 32-byte candidates proceed to the
existing first-page authentication check. A candidate is retained only when it
authenticates one database under the bound account root.

The implementation opens peer processes with query/read rights only. It does
not serialize or log candidates, account identifiers, or filesystem locations.
Synthetic address-space fixtures cover the object layout; automated tests do
not inspect a live application process.
