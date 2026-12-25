require "./decoding_error"
require "./huffman"

module Hpack
  # :nodoc:
  #
  # Reads the primitive types of RFC 7541 Section 5 from a header block.
  class BlockReader
    # Enough for every value up to `UInt32::MAX` with any prefix.
    private MAX_CONTINUATION_BYTES = 5

    def initialize(@block : Bytes)
      @position = 0
    end

    # The next byte, not consumed, or `nil` at the end of the block.
    def peek? : UInt8?
      @block[@position]?
    end

    # Reads an integer whose first byte has *prefix_bits* value bits
    # (RFC 7541 Section 5.1). The result is never above `UInt32::MAX`.
    def read_integer(prefix_bits : Int32) : Int64
      mask = (1_i64 << prefix_bits) - 1
      value = read_byte.to_i64 & mask
      return value if value < mask

      MAX_CONTINUATION_BYTES.times do |i|
        byte = read_byte
        value += (byte & 0x7f).to_i64 << (7 * i)
        raise DecodingError.new("Integer is too large") if value > UInt32::MAX
        return value if byte < 0x80
      end
      raise DecodingError.new("Integer has more than #{MAX_CONTINUATION_BYTES} continuation bytes")
    end

    # Reads a string literal (RFC 7541 Section 5.2).
    def read_string : String
      huffman = peek?.try(&.bit(7)) == 1
      length = read_integer(7)
      remaining = @block.size - @position
      if length > remaining
        raise DecodingError.new("Truncated string: expected #{length} bytes, got #{remaining}")
      end
      bytes = @block[@position, length.to_i32]
      @position += bytes.size
      huffman ? Huffman.decode(bytes) : String.new(bytes)
    end

    private def read_byte : UInt8
      byte = peek? || raise DecodingError.new("Unexpected end of header block")
      @position += 1
      byte
    end
  end
end
