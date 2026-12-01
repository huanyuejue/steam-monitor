# Stable 1794536281: encrypted-ticket IPC mapping correction

This correction is restricted to `steamclient64.dll` SHA-256
`669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b`.
The repository README lists this as Stable build `1794536281`.
Do not infer the same indexes for other Stable or Beta clients.

## Static evidence

Reading the PE file, without loading the DLL, gives the `IClientUser` vtable at
RVA `0x1357D28`. Its slots and the method-name strings referenced inside their
wrappers are:

| Slot | Wrapper RVA | Referenced method name | funcHash | fencepost |
|---:|---|---|---|---|
| 120 | `0x74E130` | `AdvertiseGame` | `0xBBB80477` | `0xBC2703B9` |
| 121 | `0x884EC0` | `RequestEncryptedAppTicket` | `0x25D6BB1C` | `0x2646F563` |
| 122 | `0x794140` | `GetEncryptedAppTicket` | `0xE0468CB5` | `0xE0B84102` |

`wrapper_rva` is the qword at `vtable_rva + slot * 8`, minus the PE image base.
The following instruction RVAs independently identify the method and its two
outgoing IPC constants (both immediates are passed to the 4-byte append helper):

| Method | funcHash write | fencepost write | Method-name reference |
|---|---|---|---|
| AdvertiseGame | `0x74E19E` | `0x74E20F` | `0x74E227` |
| RequestEncryptedAppTicket | `0x884F29` | `0x884F7B` | `0x884F9B` |
| GetEncryptedAppTicket | `0x7941BC` | `0x7941F3` | `0x79420D` |

The request wrapper serializes a length and a byte buffer (`argc = 2`) and reads
an 8-byte asynchronous-call handle. The get wrapper serializes the maximum
buffer size (`argc = 1`) and reads a boolean, ticket size and ticket bytes.

## Failure explained

The previous TOML labelled slot 120 as `RequestEncryptedAppTicket` and slot 121
as `GetEncryptedAppTicket`. As a result, a request could be dispatched to the
get-ticket post-handler and its asynchronous-call response overwritten with a
different response layout. The subsequent `GetAPICallResult` then fails.
This matches the reported extraction error; it is not evidence of a login or
license failure.

The public `SteamUser023` interface's request/get slots (21/22) are not changed.
The core, ticket contents and account records are not modified by this PR.

## Regeneration

The exact SHA profile includes all six methods, since this Stable build's
remaining IPC constants also differ from the legacy `stable` defaults. The
existing channel defaults and all other checked-in descriptors remain untouched.
Addresses are still resolved through the existing RTTI/vtable/pdata path.

```sh
python tools/resolve_ipc.py resolve --dll /path/to/steamclient64.dll \
  --channel stable --out-dir /path/to/output/ipc \
  --verify ipc/steamclient/669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b.toml
```

This is a static mapping correction. A successful generator run or offline unit
test does not establish successful ticket extraction or game launch. No raw
tickets, account IDs, private logs or client DLL are included.
