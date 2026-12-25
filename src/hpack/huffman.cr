require "./huffman_error"

module Hpack
  # The static Huffman code of RFC 7541 Appendix B, shared by HPACK (HTTP/2) and
  # QPACK (HTTP/3). Can be loaded on its own with `require "hpack/huffman"`.
  #
  # Strings are treated as bytes and need not be valid UTF-8. All methods are
  # stateless and safe to call in parallel.
  #
  # ```
  # encoded = Hpack::Huffman.encode("www.example.com")
  # encoded.size                   # => 12
  # Hpack::Huffman.decode(encoded) # => "www.example.com"
  # ```
  module Huffman
    # Code length in bits of each byte value, and of EOS (256).
    #
    # The code is canonical: ordered by length and then by symbol, each code is the
    # previous one plus one. The lengths therefore determine all other tables.
    private LENGTHS = UInt8.slice(
      13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
      28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
      6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
      5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
      13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
      7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
      15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
      6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
      20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
      24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
      22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
      21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
      26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
      19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
      20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
      26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
      30,
    )

    private EOS             = 256
    private MIN_CODE_LENGTH =   5
    private MAX_CODE_LENGTH =  30

    # Bits resolved by one lookup in `LOOKUP`. Codes up to this length are decoded
    # directly, which covers everything common in header fields.
    private LOOKUP_BITS = 12

    # Decoded strings up to this size are assembled on the stack.
    private DECODE_BUFFER_SIZE = 4096

    # Input bytes encoded at a time when writing to an `IO`. Each one produces less
    # than 4 bytes, and less than 4 can be left over from the previous chunk.
    private ENCODE_CHUNK_SIZE  = 128
    private ENCODE_BUFFER_SIZE = 516

    # All codes of one length above `LOOKUP_BITS`. *first* and *limit* are the first
    # code and the end of the last one, aligned to the top of a 32-bit word.
    # *offset* is the position of the first symbol in `SYMBOLS`.
    private record LongCodes, length : Int32, first : UInt64, limit : UInt64, offset : Int32

    # Symbols in the order of their codes.
    private SYMBOLS = Slice(Int32).new(LENGTHS.size, &.itself).sort_by! { |symbol| {LENGTHS[symbol], symbol} }

    # For each symbol, its code shifted left by 8, plus the code length.
    private CODES = begin
      codes = Slice(UInt64).new(LENGTHS.size, 0_u64)
      code = 0_u64
      length = 0
      SYMBOLS.each do |symbol|
        code <<= LENGTHS[symbol] - length
        length = LENGTHS[symbol].to_i
        codes[symbol] = code << 8 | length
        code += 1
      end
      codes
    end

    # What the next `LOOKUP_BITS` bits decode to: one symbol, or two if both codes
    # fit. *count* is 0 if the first code is longer, and *second* is unused if
    # *count* is 1. *length* is the number of bits decoded.
    private record Lookup, first : UInt8, second : UInt8, count : UInt8, length : UInt8

    private LOOKUP = begin
      single = Slice(Lookup).new(1 << LOOKUP_BITS, Lookup.new(0, 0, 0, 0))
      SYMBOLS.each do |symbol|
        length = LENGTHS[symbol]
        next if length > LOOKUP_BITS
        free_bits = LOOKUP_BITS - length
        first = (CODES[symbol] >> 8) << free_bits
        single[first, 1 << free_bits].fill(Lookup.new(symbol.to_u8, 0, 1, length))
      end
      single.map_with_index do |entry, bits|
        following = single[(bits << entry.length) & (single.size - 1)]
        length = entry.length + following.length
        next entry if entry.count == 0 || following.count == 0 || length > LOOKUP_BITS
        Lookup.new(entry.first, following.first, 2, length)
      end
    end

    # The codes longer than `LOOKUP_BITS`, shortest first.
    private LONG_CODES = begin
      ranges = [] of LongCodes
      offset = 0
      SYMBOLS.chunk_while { |symbol, following| LENGTHS[symbol] == LENGTHS[following] }.each do |symbols|
        length = LENGTHS[symbols.first].to_i
        if length > LOOKUP_BITS
          first = (CODES[symbols.first] >> 8) << (32 - length)
          limit = ((CODES[symbols.last] >> 8) + 1) << (32 - length)
          ranges << LongCodes.new(length, first, limit, offset)
        end
        offset += symbols.size
      end
      ranges
    end

    # Returns the size in bytes of the encoded form of *string*, including padding.
    #
    # ```
    # Hpack::Huffman.encoded_size("www.example.com") # => 12
    # Hpack::Huffman.encoded_size("")                # => 0
    # ```
    def self.encoded_size(string : String) : Int64
      lengths = LENGTHS
      bits = 0_i64
      string.each_byte { |byte| bits &+= lengths.unsafe_fetch(byte) }
      (bits + 7) // 8
    end

    # Returns the encoded form of *string*.
    #
    # Raises `ArgumentError` if that would exceed the maximum size of `Bytes`. This
    # can only happen for strings above 500 MiB.
    #
    # ```
    # Hpack::Huffman.encode("custom-key").hexstring # => "25a849e95ba97d7f"
    # ```
    def self.encode(string : String) : Bytes
      size = encoded_size(string)
      raise ArgumentError.new("Encoded string is too large: #{size} bytes") if size > Int32::MAX
      output = Bytes.new(size)
      encode_chunk(string.to_slice, output.to_unsafe, 0_u64, 0, last: true)
      output
    end

    # Writes the encoded form of *string* to *io*.
    #
    # ```
    # io = IO::Memory.new
    # Hpack::Huffman.encode("custom-key", io)
    # io.to_slice.hexstring # => "25a849e95ba97d7f"
    # ```
    def self.encode(string : String, io : IO) : Nil
      buffer = uninitialized UInt8[ENCODE_BUFFER_SIZE]
      input = string.to_slice
      accumulator = 0_u64
      pending = 0
      until input.empty?
        chunk = input[0, Math.min(ENCODE_CHUNK_SIZE, input.size)]
        input += chunk.size
        size, accumulator, pending = encode_chunk(chunk, buffer.to_unsafe, accumulator, pending, last: input.empty?)
        io.write(buffer.to_slice[0, size])
      end
    end

    # Appends the codes of *input* to the *pending* low bits of *accumulator* and
    # stores the result in *output*. Returns the number of bytes stored and the new
    # accumulator state. If *last*, pads with ones so that no bits are left.
    private def self.encode_chunk(input : Bytes, output : UInt8*, accumulator : UInt64, pending : Int32, last : Bool) : {Int32, UInt64, Int32}
      codes = CODES
      start = output
      input.each do |byte|
        entry = codes.unsafe_fetch(byte)
        length = (entry & 0xff).to_i32!
        accumulator = accumulator << length | entry >> 8
        pending &+= length
        # At most 31 + 30 bits are pending here, so the accumulator cannot overflow.
        if pending >= 32
          pending &-= 32
          IO::ByteFormat::BigEndian.encode((accumulator >> pending).to_u32!, Slice.new(output, 4))
          output += 4
        end
      end

      if last
        padding = -pending & 7
        accumulator = accumulator << padding | (1_u64 << padding) &- 1
        pending += padding
      end
      while pending >= 8
        pending &-= 8
        output.value = (accumulator >> pending).to_u8!
        output += 1
      end
      {(output - start).to_i32, accumulator, pending}
    end

    # Decodes *bytes*, which must contain exactly one encoded string.
    #
    # Raises `HuffmanError` if the data is invalid, or if the result could exceed the
    # maximum size of a `String`.
    #
    # ```
    # Hpack::Huffman.decode("25a849e95ba97d7f".hexbytes) # => "custom-key"
    # ```
    def self.decode(bytes : Bytes) : String
      max_size = bytes.size.to_i64 * 8 // MIN_CODE_LENGTH
      if max_size <= DECODE_BUFFER_SIZE
        buffer = uninitialized UInt8[DECODE_BUFFER_SIZE]
        size = decode(bytes, buffer.to_unsafe)
        String.new(buffer.to_slice[0, size])
      elsif max_size < Int32::MAX
        String.new(max_size.to_i32) { |pointer| {decode(bytes, pointer), 0} }
      else
        raise HuffmanError.new("Huffman string of #{bytes.size} bytes is too long")
      end
    end

    # Decodes *input* into *output*, which must have room for the longest possible
    # result. Returns the number of bytes stored.
    private def self.decode(input : Bytes, output : UInt8*) : Int32
      lookup = LOOKUP
      start = output
      position = 0
      # The next `available` bits of input, aligned to the top.
      window = 0_u64
      available = 0

      loop do
        window, available, position = refill(input, window, available, position)
        break if available < MAX_CODE_LENGTH + 2 * LOOKUP_BITS

        # At least 54 bits are available: enough for two lookups and then any code.
        entry = Lookup.new(0, 0, 0, 0)
        3.times do
          entry = lookup.unsafe_fetch(window >> (64 - LOOKUP_BITS))
          break if entry.count == 0
          # There is always room for two: the 30 bits left hold 6 symbols.
          output[0] = entry.first
          output[1] = entry.second
          output += entry.count
          window <<= entry.length
          available &-= entry.length
        end
        next if entry.count != 0

        symbol, length = long_symbol(window)
        raise HuffmanError.new("Huffman string contains EOS") if symbol == EOS
        output.value = symbol.to_u8!
        output += 1
        window <<= length
        available &-= length
      end

      # Less than 54 bits are left. Filling up with ones turns padding into a code
      # that is longer than what is available.
      while available > 0
        window |= UInt64::MAX >> available
        symbol, length = next_symbol(window)
        break if length > available
        raise HuffmanError.new("Huffman string contains EOS") if symbol == EOS
        output.value = symbol.to_u8!
        output += 1
        window <<= length
        available &-= length
      end
      check_padding(window, available)
      (output - start).to_i32
    end

    # Adds input to *window* until at least 56 bits are available or the input ends.
    @[AlwaysInline]
    private def self.refill(input : Bytes, window : UInt64, available : Int32, position : Int32) : {UInt64, Int32, Int32}
      if input.size - position >= 8
        word = IO::ByteFormat::BigEndian.decode(UInt64, Slice.new(input.to_unsafe + position, 8))
        # This may add bits beyond the counted ones. Adding them again later does not
        # change them.
        count = (63 - available) >> 3
        return {window | word >> available, available &+ (count << 3), position &+ count}
      end

      while available <= 56 && position < input.size
        window |= input.unsafe_fetch(position).to_u64 << (56 - available)
        position &+= 1
        available &+= 8
      end
      {window, available, position}
    end

    private def self.check_padding(window : UInt64, size : Int32) : Nil
      return if size == 0
      raise HuffmanError.new("Huffman padding is longer than 7 bits") if size > 7
      raise HuffmanError.new("Huffman padding is not all ones") if window != UInt64::MAX
    end

    # Returns the symbol whose code is at the top of *window*, and the length of that
    # code.
    private def self.next_symbol(window : UInt64) : {Int32, Int32}
      entry = LOOKUP[window >> (64 - LOOKUP_BITS)]
      return long_symbol(window) if entry.count == 0
      {entry.first.to_i32, LENGTHS[entry.first].to_i32}
    end

    # Returns the symbol whose code, longer than `LOOKUP_BITS`, is at the top of
    # *window*, and the length of that code.
    private def self.long_symbol(window : UInt64) : {Int32, Int32}
      word = window >> 32
      # The last range ends at 2**32, so there is always a match.
      codes = LONG_CODES.find! { |range| word < range.limit }
      {SYMBOLS[codes.offset + ((word - codes.first) >> (32 - codes.length))], codes.length}
    end
  end
end
