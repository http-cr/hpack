# HPACK

HPACK (Header Compression for HTTP/2) encoder, decoder, and Huffman codec for Crystal, implementing [RFC 7541](https://datatracker.ietf.org/doc/html/rfc7541) with [RFC 9113](https://datatracker.ietf.org/doc/html/rfc9113) header name validation.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  hpack:
    github: http-cr/hpack
```

## Usage

### Decoding

```crystal
require "hpack"

decoder = Hpack::Decoder.new
encoded_headers = Bytes[0x82, 0x84] # :method GET, :path /

# Ordered list of {name, value} pairs (preserves duplicate headers like set-cookie)
pairs = decoder.decode_list(encoded_headers)
puts pairs # [{":method", "GET"}, {":path", "/"}]

# Streaming block form (preserves duplicates without allocating an intermediate array)
decoder.decode(encoded_headers) do |name, value|
  puts "#{name}: #{value}"
end

# Hash form (duplicate header names overwrite earlier values)
headers = decoder.decode(encoded_headers)
puts headers # {":method" => "GET", ":path" => "/"}
```

### Encoding

```crystal
require "hpack"

encoder = Hpack::Encoder.new

# Encode from a Hash, an Enumerable of {String, String} pairs, or HTTP::Headers
headers = [
  {":method", "GET"},
  {":path", "/"},
  {":authority", "www.example.com"},
]
encoded = encoder.encode(headers)

# Stream directly to an IO
io = IO::Memory.new
encoder.encode(headers, io)

# Disable Huffman encoding if desired (enabled by default when beneficial)
plain_encoder = Hpack::Encoder.new(use_huffman: false)
```

Sensitive headers (`authorization`, `cookie`, and `set-cookie`, plus any custom `sensitive_headers`) are encoded using the Literal Header Field Never Indexed representation per RFC 7541 Section 7.1.3.

### Huffman Encoding/Decoding

```crystal
require "hpack/huffman"

encoded = Hpack::Huffman.encode("www.example.com")
decoded = Hpack::Huffman.decode(encoded)

if Hpack::Huffman.should_encode?("some-string")
  # Huffman encoding is strictly shorter than the raw bytes
end
```

## API

### Errors

- `Hpack::Error < Exception` — base error class for all HPACK errors (including invalid encoder inputs such as uppercase header names or negative table sizes).
- `Hpack::DecodingError < Hpack::Error` — raised on malformed HPACK input, invalid indices, integer overflow, or dynamic table size violations.
- `Hpack::HuffmanError < Hpack::DecodingError` — raised on invalid Huffman padding, EOS symbols in input, or truncated Huffman streams.

### `Hpack::Decoder`

- `.new(max_dynamic_table_size : Int32 = 4096, validate_names : Bool = true)` — creates a decoder with the given maximum dynamic table size and optional RFC 9113 lowercase header name validation.
- `#decode(data : Bytes, & : String, String ->) : Nil` — decodes a header block, yielding each `(name, value)` pair in wire order.
- `#decode_list(data : Bytes) : Array(Tuple(String, String))` — decodes a header block into an ordered array of `{name, value}` pairs, preserving duplicates.
- `#decode(data : Bytes) : Hash(String, String)` — decodes a header block into a `Hash(String, String)` (duplicate header names overwrite earlier values).
- `#max_table_size=(new_max : Int32) : Nil` — updates the protocol-negotiated maximum dynamic table size (e.g., from `SETTINGS_HEADER_TABLE_SIZE`).
- `#dynamic_table_size`, `#max_dynamic_table_size`, `#protocol_max_dynamic_table_size`, `#validate_names?` / `#validate_names=`.

### `Hpack::Encoder`

- `.new(max_dynamic_table_size : Int32 = 4096, use_huffman : Bool = true, sensitive_headers : Set(String) = Set(String).new)` — creates an encoder with the given maximum dynamic table size, Huffman preference, and additional never-indexed header names.
- `#encode(headers : Hash(String, String) | Enumerable(Tuple(String, String)) | HTTP::Headers) : Bytes` — encodes headers to HPACK bytes (`HTTP::Headers` emits pseudo-headers first and lowercases header names).
- `#encode(headers, io : IO) : Nil` — encodes headers directly to `io`.
- `#update_max_table_size(size : Int32) : Nil` / `#max_table_size=(size : Int32) : Nil` — updates the maximum dynamic table size and queues Dynamic Table Size Update instruction(s) for the next `#encode` call per RFC 7541 Section 4.2.
- `#encode_dynamic_table_size_update(size : Int32, io : IO) : Nil` — immediately encodes a Dynamic Table Size Update instruction to `io`.
- `#dynamic_table_size`, `#max_dynamic_table_size`, `#use_huffman?` / `#use_huffman=`.

### `Hpack::Huffman`

- `.encode(string : String) : Bytes` — Huffman-encodes `string`.
- `.encode(string : String, io : IO) : Nil` — Huffman-encodes `string` directly into `io`.
- `.decode(bytes : Bytes) : String` — decodes Huffman-encoded bytes with strict RFC 7541 Section 5.2 validation.
- `.decode(io : IO, length : Int32) : String` — decodes `length` Huffman-encoded bytes from `io`.
- `.encoded_size(string : String) : Int32` (alias `.encoded_bytesize`) — computes the Huffman-encoded byte length without allocating.
- `.should_encode?(string : String) : Bool` — returns `true` if Huffman encoding produces strictly fewer bytes than the raw string.

## QPACK Compatibility

The `Hpack::Huffman` module can be directly reused by QPACK implementations, as both HPACK (HTTP/2) and QPACK (HTTP/3) use the identical Huffman code table defined in RFC 7541 Appendix B.

## Interoperability Testing

This repository includes a spec harness for the official [http2jp/hpack-test-case](https://github.com/http2jp/hpack-test-case) corpus (`spec/hpack_test_case_spec.cr`), covering decoding across reference implementations (`nghttp2`, `go-hpack`, `node-http2-hpack`, `python-hpack`, `haskell-http2-*`, `swift-nio-hpack-*`) and encoder/decoder round-trips on `raw-data`:

```bash
git clone https://github.com/http2jp/hpack-test-case /tmp/hpack-test-case
HPACK_TEST_CASE_DIR=/tmp/hpack-test-case crystal spec spec/hpack_test_case_spec.cr
```

## Benchmarks

Run the microbenchmarks in release mode:

```bash
crystal run --release bench/hpack_bench.cr
```

## Development

```bash
# Run specs with all compiler warnings enabled
crystal spec --warnings=all

# Check formatting
crystal tool format --check

# Run linter
ameba
```

## Contributing

1. Fork it (<https://github.com/http-cr/hpack/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Run tests (`crystal spec --warnings=all`)
4. Format code (`crystal tool format`) and run `ameba`
5. Commit your changes (`git commit -am 'Add some feature'`)
6. Push to the branch (`git push origin my-new-feature`)
7. Create a new Pull Request

## Contributors

- [Stephen Belanger](https://github.com/qard) - creator and maintainer

## License

MIT License - see [LICENSE](LICENSE) file for details.
