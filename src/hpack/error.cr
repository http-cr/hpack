module Hpack
  # Base exception class for all HPACK encoding and decoding errors.
  #
  # Raised directly by `Encoder` when given invalid inputs (such as a negative
  # dynamic table size or an uppercase header name violating RFC 9113 Section 8.2.1).
  #
  # ```
  # encoder = Hpack::Encoder.new
  # begin
  #   encoder.encode({"Content-Type" => "text/plain"})
  # rescue ex : Hpack::Error
  #   puts ex.message
  # end
  # ```
  class Error < Exception
  end

  # Raised when `Decoder` encounters malformed or protocol-invalid HPACK data.
  #
  # Common causes include:
  # - Out-of-bounds static or dynamic table indices (RFC 7541 Section 2.3.3)
  # - Dynamic table size updates after a header field or exceeding the protocol limit (RFC 7541 Section 4.2)
  # - Integer overflows, excessive continuation bytes, or truncated encodings (RFC 7541 Section 5.1–5.2)
  # - Uppercase literal header names when `Decoder#validate_names?` is `true` (RFC 9113 Section 8.2.1)
  #
  # ```
  # decoder = Hpack::Decoder.new
  # begin
  #   decoder.decode(Bytes[0x80]) # index 0 is invalid per RFC 7541 §2.3.3
  # rescue ex : Hpack::DecodingError
  #   puts ex.message
  # end
  # ```
  class DecodingError < Error
  end

  # Raised when `Huffman` encounters invalid RFC 7541 Appendix B Huffman data.
  #
  # Common causes include:
  # - Presence of the EOS symbol in the decoded stream (RFC 7541 Section 5.2)
  # - Trailing padding longer than 7 bits or not consisting of `1` bits (MSB of EOS)
  # - Negative length or unexpected EOF when reading from an `IO`
  #
  # ```
  # begin
  #   Hpack::Huffman.decode(Bytes[0xff, 0xff, 0xff, 0xff])
  # rescue ex : Hpack::HuffmanError
  #   puts ex.message
  # end
  # ```
  class HuffmanError < DecodingError
  end
end
