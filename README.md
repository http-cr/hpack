# HPACK

HPACK (Header Compression for HTTP/2) encoder and decoder implementation for Crystal.

This implementation is **100% compliant** with [RFC 7541](https://tools.ietf.org/html/rfc7541).

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  hpack:
    github: Sequins-dev/hpack
```

## Usage

### Decoding

```crystal
require "hpack"

# Create a decoder instance
decoder = Hpack::Decoder.new

# Decode HPACK-encoded header block
encoded_headers = Bytes[0x82, 0x84]  # :method GET, :path /
headers = decoder.decode(encoded_headers)

puts headers  # {":method" => "GET", ":path" => "/"}
```

### Encoding

```crystal
require "hpack"

# Create an encoder instance
encoder = Hpack::Encoder.new

# Encode headers
headers = {
  ":method" => "GET",
  ":path" => "/",
  ":authority" => "www.example.com"
}
encoded = encoder.encode(headers)

# The encoder automatically uses Huffman encoding when beneficial
# To disable Huffman encoding:
encoder = Hpack::Encoder.new(use_huffman: false)
```

### Huffman Encoding/Decoding

```crystal
require "hpack/huffman"

# Encode a string with Huffman encoding
encoded = Hpack::Huffman.encode("www.example.com")

# Decode Huffman-encoded data
decoded = Hpack::Huffman.decode(encoded)

# Check if encoding would save space
if Hpack::Huffman.should_encode?("some-string")
  # Encoding is beneficial
end
```

## API

### `Hpack::Decoder`

#### `.new(max_dynamic_table_size : Int32 = 4096)`

Creates a new HPACK decoder with the specified maximum dynamic table size.

#### `#decode(data : Bytes) : Hash(String, String)`

Decodes an HPACK-encoded header block and returns a hash of header name-value pairs.

The decoder maintains state across multiple calls to support dynamic table references.

### `Hpack::Encoder`

#### `.new(max_dynamic_table_size : Int32 = 4096, use_huffman : Bool = true)`

Creates a new HPACK encoder with the specified maximum dynamic table size and Huffman encoding preference.

#### `#encode(headers : Hash(String, String)) : Bytes`

Encodes headers to HPACK format and returns the encoded bytes.

#### `#encode(headers : Hash(String, String), io : IO) : Nil`

Encodes headers to HPACK format and writes to the given IO.

#### `#update_max_table_size(size : Int32) : Nil`

Updates the maximum dynamic table size.

### `Hpack::Huffman`

#### `.encode(str : String) : Bytes`

Encodes a string using Huffman encoding.

#### `.decode(data : Bytes) : String`

Decodes Huffman-encoded data.

#### `.encoded_size(str : String) : Int32`

Calculates the encoded size in bytes without actually encoding.

#### `.should_encode?(str : String) : Bool`

Returns true if Huffman encoding would save space compared to the original string.

## QPACK Compatibility

The `Hpack::Huffman` module can be directly reused by QPACK implementations, as both HPACK (HTTP/2) and QPACK (HTTP/3) use the identical Huffman code table defined in RFC 7541 Appendix B.

## Development

```bash
# Install dependencies
shards install

# Run tests
crystal spec

# Format code
crystal tool format
```

## Contributing

1. Fork it (https://github.com/Sequins-dev/hpack/fork)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Run tests (`crystal spec`)
4. Format code (`crystal tool format`)
5. Commit your changes (`git commit -am 'Add some feature'`)
6. Push to the branch (`git push origin my-new-feature`)
7. Create a new Pull Request

## Contributors

- [Stephen Belanger](https://github.com/qard) - creator and maintainer

## License

MIT License - see LICENSE file for details
