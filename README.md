# HPACK

HPACK header compression for HTTP/2 in Crystal: an encoder, a decoder and the Huffman
code, implementing [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541). Fields are
checked against the minimum validity rules of
[RFC 9113 Section 8.2.1](https://www.rfc-editor.org/rfc/rfc9113#section-8.2.1).

This shard has no dependencies. It is not an HTTP/2 implementation: framing, settings
and message rules are up to the caller.

## Installation

Add this to your application's `shard.yml` and run `shards install`:

```yaml
dependencies:
  hpack:
    github: http-cr/hpack
    version: ~> 1.0
```

## Usage

A connection needs one `Hpack::Encoder` for the blocks it sends and one
`Hpack::Decoder` for the blocks it receives.

```crystal
require "hpack"

encoder = Hpack::Encoder.new
decoder = Hpack::Decoder.new

block = encoder.encode([
  {":method", "GET"},
  {":path", "/"},
  {"accept", "*/*"},
])

decoder.decode(block).each do |field|
  puts "#{field.name}: #{field.value}"
end
```

`#encode` returns `Bytes`. It accepts a `Hash(String, String)`, any `Enumerable` of
`{name, value}` tuples or `Hpack::HeaderField`s, and `HTTP::Headers`. Names must be
lowercase, except in `HTTP::Headers`, where they are converted:

```crystal
encoder = Hpack::Encoder.new
response = encoder.encode({":status" => "200"}, HTTP::Headers{"Content-Type" => "text/plain"})
trailers = encoder.encode(HTTP::Headers{"X-Checksum" => "abc"})
```

`#decode` returns an `Array(Hpack::HeaderField)` in wire order, including duplicates.
Clients may split `cookie` into several fields, which have to be joined with `"; "`.

### Keeping both sides in sync

Compression state is shared by all streams of a connection, so:

- Decode every block that arrives, in order, even for streams that were reset.
- Send every block that `#encode` returns, in order.
- Serialize access. Encoders and decoders are not thread-safe. Separate instances can be
  used in parallel.

### Errors

| Error | Meaning | Reaction |
|---|---|---|
| `Hpack::DecodingError`, `Hpack::HuffmanError` | The block violates RFC 7541. The decoder cannot be used again. | Close the connection with `COMPRESSION_ERROR` |
| `Hpack::MalformedHeaderError` | A field name or value is invalid. | Decoding: reset the stream. Encoding: nothing was encoded; fix the input |
| `Hpack::HeaderListTooLargeError` | The decoded list exceeds `max_header_list_size`. | Refuse the request, for example with status 431 |

After the last two, the encoder or decoder is still in sync with the peer. All of them
inherit from `Hpack::Error`. Table sizes outside `0..UInt32::MAX` raise `ArgumentError`.

A field is valid if its name is a lowercase token, optionally after one colon, and its
value has no NUL, CR or LF and no space or tab at either end. The caller has to check
everything else, such as which pseudo-headers are present, their order, and
connection-specific fields. `Hpack::Decoder.new(validate: false)` returns invalid fields,
to be checked with `HeaderField#valid?`.

### Settings

```crystal
decoder = Hpack::Decoder.new(max_header_list_size: 32_768) # the default is 65,536; nil disables it
encoder = Hpack::Encoder.new(max_table_size: 16_384)       # the default is 4,096

# When the peer acknowledges the SETTINGS_HEADER_TABLE_SIZE that was sent to it:
decoder.max_table_size = 8192

# When SETTINGS_HEADER_TABLE_SIZE arrives from the peer:
encoder.peer_max_table_size = 65_536
encoder.dynamic_table_capacity # => 16384
```

Both start with the 4,096 bytes that HTTP/2 prescribes. The encoder uses the lower of its
own maximum and the peer's, so a peer cannot make it use more memory. The caller must
limit the size of the blocks passed to the decoder.

### Sensitive fields

`authorization`, `cookie`, `proxy-authorization` and `set-cookie` are always encoded as
never-indexed literals, which protects them against attacks that observe the compressed
size. More names can be added, and single fields can be marked. The decoder reports the
marking, and passing decoded fields to an encoder preserves it, as proxies must do.

```crystal
encoder = Hpack::Encoder.new(sensitive_headers: ["x-api-key"])
encoder.encode([
  Hpack::HeaderField.new("x-session", "secret", sensitive: true),
])
```

### Huffman code

QPACK (HTTP/3) uses the same code. It can be loaded separately.

```crystal
require "hpack/huffman"

encoded = Hpack::Huffman.encode("www.example.com")
encoded.size                                    # => 12
Hpack::Huffman.encoded_size("www.example.com")  # => 12
Hpack::Huffman.decode(encoded)                  # => "www.example.com"
```

## Development

```bash
crystal spec --warnings=all
crystal tool format --check src spec tools bench
ameba
crystal run tools/doc_examples.cr           # examples in this file and in the doc comments
crystal run --release tools/fuzz.cr -- 60   # 60 seconds each of round trips and hostile input
crystal run --release bench/hpack_bench.cr
```

CI also runs these comparisons with other implementations. Usage is described at the top
of each file:

- `tools/differential.py`: the Python package `hpack`, in both directions and with damaged
  blocks
- `tools/corpus.cr`: the recorded sessions of
  [hpack-test-case](https://github.com/http2jp/hpack-test-case)
- `tools/h2c_interop.sh`: HTTP/2 connections with nghttp2 that keep resizing the tables

## Contributing

1. Fork it (<https://github.com/http-cr/hpack/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Make your change, with specs, and run the commands above
4. Create a new pull request

## Contributors

- [Stephen Belanger](https://github.com/qard) - creator and maintainer

## License

MIT License - see [LICENSE](LICENSE) for details.
