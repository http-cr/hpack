require "./hpack/*"

# HPACK (Header Compression for HTTP/2) encoder, decoder, and Huffman codec.
#
# Implements [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541) (HPACK) with
# [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113) HTTP/2 header validation
# rules. The `Hpack::Huffman` module is also reusable by QPACK (HTTP/3)
# implementations.
#
# ### Main Components
#
# - `Hpack::Encoder`: Stateful HPACK header block encoder with dynamic table
#   management, optional Huffman compression, and never-indexed sensitive headers.
# - `Hpack::Decoder`: Stateful HPACK header block decoder with dynamic table
#   management and strict validation.
# - `Hpack::Huffman`: Standalone RFC 7541 Appendix B Huffman encoder/decoder.
# - `Hpack::Error`, `Hpack::DecodingError`, `Hpack::HuffmanError`: Exception hierarchy.
#
# ```
# require "hpack"
#
# encoder = Hpack::Encoder.new
# decoder = Hpack::Decoder.new
#
# block = encoder.encode({
#   ":method" => "GET",
#   ":scheme" => "https",
#   ":path"   => "/index.html",
#   "accept"  => "text/html",
# })
#
# headers = decoder.decode(block)
# headers[":method"] # => "GET"
# headers["accept"]  # => "text/html"
# ```
module Hpack
  # Current semantic version of the `hpack` shard.
  #
  # ```
  # Hpack::VERSION # => "1.0.0"
  # ```
  VERSION = "1.0.0"
end
