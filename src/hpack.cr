require "./hpack/*"

# HPACK header compression for HTTP/2
# ([RFC 7541](https://www.rfc-editor.org/rfc/rfc7541)), with the field validity
# checks of [RFC 9113 Section 8.2.1](https://www.rfc-editor.org/rfc/rfc9113#section-8.2.1).
#
# - `Encoder` and `Decoder` each hold the compression state of one direction of a
#   connection.
# - `HeaderField` is a name, a value and a never-indexed marking.
# - `Huffman` is the string code, which QPACK (HTTP/3) uses too.
#
# ```
# encoder = Hpack::Encoder.new
# decoder = Hpack::Decoder.new
#
# block = encoder.encode({":method" => "GET", ":path" => "/", "accept" => "text/html"})
# decoder.decode(block).each do |field|
#   puts "#{field.name}: #{field.value}"
# end
# ```
module Hpack
  # Version of this shard.
  VERSION = "1.0.0"
end
