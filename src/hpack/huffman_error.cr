require "./decoding_error"

module Hpack
  # Raised by `Huffman.decode` for data that RFC 7541 Section 5.2 forbids: an
  # encoded EOS symbol, padding of 8 bits or more, or padding that is not all ones.
  #
  # ```
  # begin
  #   Hpack::Huffman.decode(Bytes[0xff])
  # rescue ex : Hpack::HuffmanError
  #   ex.message # => "Huffman padding is longer than 7 bits"
  # end
  # ```
  class HuffmanError < DecodingError
  end
end
