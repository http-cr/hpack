require "deque"
require "io"
require "./error"
require "./huffman"

module Hpack
  # Stateful HPACK (Header Compression for HTTP/2) decoder implementing
  # [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541).
  #
  # A `Decoder` maintains a dynamic header table across sequential header blocks
  # on a single HTTP/2 connection. Because dynamic table state is mutated during
  # decoding, each connection should own its own `Decoder` instance (it is not
  # safe to share concurrently across fibers without synchronization).
  #
  # ```
  # encoder = Hpack::Encoder.new
  # decoder = Hpack::Decoder.new
  #
  # block = encoder.encode([
  #   {":method", "GET"},
  #   {":path", "/"},
  #   {"set-cookie", "a=1"},
  #   {"set-cookie", "b=2"},
  # ])
  #
  # decoder.decode_list(block)
  # # => [{":method", "GET"}, {":path", "/"}, {"set-cookie", "a=1"}, {"set-cookie", "b=2"}]
  # ```
  class Decoder
    # The 61-entry static header table defined in RFC 7541 Appendix A.
    #
    # HPACK wire indices are 1-based (`1..61`), while this array is 0-based
    # (`STATIC_TABLE[0]` corresponds to HPACK index `1`, `{":authority", ""}`).
    #
    # ```
    # Hpack::Decoder::STATIC_TABLE.size # => 61
    # Hpack::Decoder::STATIC_TABLE[1]   # => {":method", "GET"}
    # ```
    STATIC_TABLE = [
      {":authority", ""},
      {":method", "GET"},
      {":method", "POST"},
      {":path", "/"},
      {":path", "/index.html"},
      {":scheme", "http"},
      {":scheme", "https"},
      {":status", "200"},
      {":status", "204"},
      {":status", "206"},
      {":status", "304"},
      {":status", "400"},
      {":status", "404"},
      {":status", "500"},
      {"accept-charset", ""},
      {"accept-encoding", "gzip, deflate"},
      {"accept-language", ""},
      {"accept-ranges", ""},
      {"accept", ""},
      {"access-control-allow-origin", ""},
      {"age", ""},
      {"allow", ""},
      {"authorization", ""},
      {"cache-control", ""},
      {"content-disposition", ""},
      {"content-encoding", ""},
      {"content-language", ""},
      {"content-length", ""},
      {"content-location", ""},
      {"content-range", ""},
      {"content-type", ""},
      {"cookie", ""},
      {"date", ""},
      {"etag", ""},
      {"expect", ""},
      {"expires", ""},
      {"from", ""},
      {"host", ""},
      {"if-match", ""},
      {"if-modified-since", ""},
      {"if-none-match", ""},
      {"if-range", ""},
      {"if-unmodified-since", ""},
      {"last-modified", ""},
      {"link", ""},
      {"location", ""},
      {"max-forwards", ""},
      {"proxy-authenticate", ""},
      {"proxy-authorization", ""},
      {"range", ""},
      {"referer", ""},
      {"refresh", ""},
      {"retry-after", ""},
      {"server", ""},
      {"set-cookie", ""},
      {"strict-transport-security", ""},
      {"transfer-encoding", ""},
      {"user-agent", ""},
      {"vary", ""},
      {"via", ""},
      {"www-authenticate", ""},
    ]

    # Current size of the dynamic table in octets.
    #
    # Computed per RFC 7541 Section 4.1 as the sum of `name.bytesize + value.bytesize + 32`
    # across all entries currently stored in the dynamic table.
    #
    # ```
    # decoder = Hpack::Decoder.new
    # decoder.dynamic_table_size # => 0
    # ```
    getter dynamic_table_size : Int32

    # Active maximum size of the dynamic table in octets.
    #
    # Initialized to the `max_dynamic_table_size` passed to `#initialize` and may
    # be lowered or raised (up to `#protocol_max_dynamic_table_size`) by Dynamic
    # Table Size Update instructions in decoded header blocks (RFC 7541 Section 4.2).
    #
    # ```
    # decoder = Hpack::Decoder.new(max_dynamic_table_size: 2048)
    # decoder.max_dynamic_table_size # => 2048
    # ```
    getter max_dynamic_table_size : Int32

    # Protocol-negotiated upper bound on the dynamic table size in octets
    # (for example, HTTP/2 `SETTINGS_HEADER_TABLE_SIZE`, RFC 9113 Section 6.5.2).
    #
    # Updated via `#max_table_size=`. Any Dynamic Table Size Update instruction
    # in a decoded header block exceeding this value raises `DecodingError`.
    #
    # ```
    # decoder = Hpack::Decoder.new
    # decoder.protocol_max_dynamic_table_size # => 4096
    # decoder.max_table_size = 1024
    # decoder.protocol_max_dynamic_table_size # => 1024
    # ```
    getter protocol_max_dynamic_table_size : Int32

    # Whether literal header names are validated to contain no ASCII uppercase
    # characters (`A`–`Z`) per RFC 9113 Section 8.2.1.
    #
    # Defaults to `true`. When enabled, decoding a literal header field whose
    # name contains an uppercase ASCII letter raises `DecodingError`.
    #
    # ```
    # decoder = Hpack::Decoder.new
    # decoder.validate_names? # => true
    # decoder.validate_names = false
    # decoder.validate_names? # => false
    # ```
    property? validate_names : Bool

    @dynamic_table : Deque(Tuple(String, String))

    # Creates a new HPACK decoder with an empty dynamic table.
    #
    # - `max_dynamic_table_size`: Initial maximum dynamic table size in octets
    #   (default `4096`, matching HTTP/2 `SETTINGS_HEADER_TABLE_SIZE` per RFC 9113
    #   Section 6.5.2). Also sets `#protocol_max_dynamic_table_size`.
    # - `validate_names`: When `true` (default), rejects literal header names
    #   containing ASCII uppercase letters per RFC 9113 Section 8.2.1.
    #
    # ```
    # decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096, validate_names: true)
    # decoder.dynamic_table_size # => 0
    # ```
    def initialize(@max_dynamic_table_size : Int32 = 4096, @validate_names : Bool = true)
      @protocol_max_dynamic_table_size = @max_dynamic_table_size
      @dynamic_table = Deque(Tuple(String, String)).new
      @dynamic_table_size = 0
    end

    # Updates the protocol-negotiated maximum dynamic table size
    # (`#protocol_max_dynamic_table_size`), e.g., when applying an HTTP/2
    # `SETTINGS_HEADER_TABLE_SIZE` value (RFC 9113 Section 6.5.2).
    #
    # If the active `#max_dynamic_table_size` exceeds `new_max`, it is clamped
    # to `new_max` and the oldest entries are evicted from the dynamic table.
    #
    # Raises `DecodingError` if `new_max < 0`.
    #
    # ```
    # decoder = Hpack::Decoder.new
    # decoder.max_table_size = 1024
    # decoder.protocol_max_dynamic_table_size # => 1024
    # decoder.max_dynamic_table_size          # => 1024
    # ```
    def max_table_size=(new_max : Int32) : Nil
      raise DecodingError.new("Invalid max dynamic table size: #{new_max}") if new_max < 0
      @protocol_max_dynamic_table_size = new_max
      if @max_dynamic_table_size > new_max
        @max_dynamic_table_size = new_max
        evict_entries_if_needed
      end
    end

    # Decodes an HPACK-encoded header block, yielding each `(name, value)` pair
    # in wire order.
    #
    # Preserves duplicate header names (such as `set-cookie` or `cookie`) and
    # updates the dynamic table according to RFC 7541 Sections 4 and 6 (indexed
    # fields, literal fields with/without/never indexing, and dynamic table size
    # updates).
    #
    # Raises `DecodingError` (or `HuffmanError` for invalid Huffman strings) if
    # the header block is malformed, contains an out-of-bounds index, places a
    # dynamic table size update after a header field, exceeds
    # `#protocol_max_dynamic_table_size`, overflows an integer, is truncated, or
    # contains an uppercase literal header name while `#validate_names?` is `true`.
    #
    # ```
    # encoder = Hpack::Encoder.new
    # decoder = Hpack::Decoder.new
    # block = encoder.encode([{"set-cookie", "a=1"}, {"set-cookie", "b=2"}])
    #
    # cookies = [] of String
    # decoder.decode(block) do |name, value|
    #   cookies << value if name == "set-cookie"
    # end
    # cookies # => ["a=1", "b=2"]
    # ```
    def decode(data : Bytes, & : String, String ->) : Nil
      io = IO::Memory.new(data, writable: false)
      seen_header_field = false

      while io.pos < data.size
        byte = io.read_byte
        break if byte.nil?

        if byte & 0x80 != 0
          # Indexed Header Field (1xxxxxxx)
          seen_header_field = true
          index = decode_integer(io, byte, 7)
          name, value = lookup_table(index)
          yield name, value
        elsif byte & 0xC0 == 0x40
          # Literal Header Field with Incremental Indexing (01xxxxxx)
          seen_header_field = true
          name, value = decode_literal_header(io, byte, 6, incremental: true)
          yield name, value
        elsif byte & 0xF0 == 0x00
          # Literal Header Field without Indexing (0000xxxx)
          seen_header_field = true
          name, value = decode_literal_header(io, byte, 4, incremental: false)
          yield name, value
        elsif byte & 0xF0 == 0x10
          # Literal Header Field Never Indexed (0001xxxx)
          seen_header_field = true
          name, value = decode_literal_header(io, byte, 4, incremental: false)
          yield name, value
        elsif byte & 0xE0 == 0x20
          # Dynamic Table Size Update (001xxxxx)
          # RFC 7541 Section 4.2: MUST occur at the beginning of the first header block
          if seen_header_field
            raise DecodingError.new("Dynamic table size update must appear at the beginning of a header block")
          end
          new_size = decode_integer(io, byte, 5)
          update_dynamic_table_size(new_size)
        end
      end
    end

    # Decodes an HPACK-encoded header block into an ordered `Array` of
    # `{name, value}` tuples.
    #
    # Preserves duplicate header names and exact wire ordering. Raises
    # `DecodingError` (or `HuffmanError`) on malformed input; see `#decode(data, &)`.
    #
    # ```
    # encoder = Hpack::Encoder.new
    # decoder = Hpack::Decoder.new
    # block = encoder.encode([{":method", "GET"}, {"set-cookie", "a=1"}, {"set-cookie", "b=2"}])
    #
    # decoder.decode_list(block)
    # # => [{":method", "GET"}, {"set-cookie", "a=1"}, {"set-cookie", "b=2"}]
    # ```
    def decode_list(data : Bytes) : Array(Tuple(String, String))
      headers = Array(Tuple(String, String)).new
      decode(data) do |name, value|
        headers << {name, value}
      end
      headers
    end

    # Decodes an HPACK-encoded header block into a `Hash(String, String)`.
    #
    # NOTE: Duplicate header names overwrite earlier values. Use `#decode_list`
    # or `#decode(data) { |name, value| ... }` when duplicate headers (such as
    # `set-cookie`) must be preserved.
    #
    # Raises `DecodingError` (or `HuffmanError`) on malformed input; see `#decode(data, &)`.
    #
    # ```
    # encoder = Hpack::Encoder.new
    # decoder = Hpack::Decoder.new
    # block = encoder.encode({":method" => "GET", ":path" => "/"})
    #
    # decoder.decode(block) # => {":method" => "GET", ":path" => "/"}
    # ```
    def decode(data : Bytes) : Hash(String, String)
      headers = {} of String => String
      decode(data) do |name, value|
        headers[name] = value
      end
      headers
    end

    # Decode integer with prefix bits (RFC 7541 Section 5.1)
    private def decode_integer(io : IO, first_byte : UInt8, prefix_bits : Int32) : Int32
      max_prefix = (1 << prefix_bits) - 1
      value = (first_byte & max_prefix).to_i64

      return value.to_i32 if value < max_prefix

      # Multi-byte integer
      # Limit continuation bytes to prevent DoS attacks (5 bytes covers 35 bits > Int32::MAX)
      max_continuation_bytes = 5
      continuation_count = 0
      m = 0
      loop do
        byte = io.read_byte
        raise DecodingError.new("Incomplete integer encoding") if byte.nil?

        continuation_count += 1
        if continuation_count > max_continuation_bytes
          raise DecodingError.new("Integer encoding exceeds maximum continuation bytes")
        end

        value += (byte & 0x7F).to_i64 << m
        if value > Int32::MAX
          raise DecodingError.new("Integer overflow in HPACK decoding")
        end
        m += 7

        break if byte & 0x80 == 0
      end

      value.to_i32
    end

    # Decode literal header field
    private def decode_literal_header(io : IO, first_byte : UInt8, prefix_bits : Int32, incremental : Bool) : Tuple(String, String)
      name_index = decode_integer(io, first_byte, prefix_bits)

      name = if name_index == 0
               decoded_name = decode_string(io)
               validate_header_name(decoded_name) if @validate_names
               decoded_name
             else
               lookup_table(name_index)[0]
             end

      value = decode_string(io)

      add_to_dynamic_table(name, value) if incremental

      {name, value}
    end

    # Decode string (with optional Huffman encoding) (RFC 7541 Section 5.2)
    private def decode_string(io : IO::Memory) : String
      byte = io.read_byte
      raise DecodingError.new("Unexpected EOF while decoding string length") if byte.nil?

      huffman = (byte & 0x80) != 0
      length = decode_integer(io, byte, 7)

      remaining = io.size - io.pos
      if length < 0 || length > remaining
        raise DecodingError.new("Truncated string: expected #{length} bytes, only #{remaining} available")
      end

      return "" if length == 0

      if huffman
        slice = io.to_slice[io.pos, length]
        io.pos += length
        Huffman.decode(slice)
      else
        io.read_string(length)
      end
    end

    # Lookup header from static or dynamic table
    private def lookup_table(index : Int32) : Tuple(String, String)
      # RFC 7541 Section 2.3.3: Indices start at 1
      if index < 1
        raise DecodingError.new("Invalid index: #{index} (indices start at 1)")
      end

      if index <= STATIC_TABLE.size
        STATIC_TABLE.unsafe_fetch(index - 1)
      else
        dynamic_index = index - STATIC_TABLE.size - 1
        if dynamic_index >= @dynamic_table.size
          raise DecodingError.new("Index out of bounds: #{index} (max: #{STATIC_TABLE.size + @dynamic_table.size})")
        end
        @dynamic_table[dynamic_index]
      end
    end

    # Add entry to dynamic table
    private def add_to_dynamic_table(name : String, value : String) : Nil
      entry_size = name.bytesize + value.bytesize + 32 # RFC 7541 Section 4.1

      while @dynamic_table_size + entry_size > @max_dynamic_table_size && !@dynamic_table.empty?
        evicted = @dynamic_table.pop
        @dynamic_table_size -= (evicted[0].bytesize + evicted[1].bytesize + 32)
      end

      # RFC 7541 Section 4.4: entry larger than max table size clears table and is not added
      return if entry_size > @max_dynamic_table_size

      @dynamic_table.unshift({name, value})
      @dynamic_table_size += entry_size
    end

    # Validate header name contains no ASCII uppercase characters (RFC 9113 Section 8.2.1)
    private def validate_header_name(name : String) : Nil
      name.each_byte do |byte|
        if byte >= 'A'.ord && byte <= 'Z'.ord
          raise DecodingError.new("Invalid header name: contains uppercase character '#{byte.chr}' (RFC 9113 requires lowercase)")
        end
      end
    end

    # Update maximum dynamic table size (RFC 7541 Section 4.2 & 6.3)
    private def update_dynamic_table_size(new_size : Int32) : Nil
      if new_size < 0
        raise DecodingError.new("Invalid dynamic table size update: negative size (#{new_size})")
      end

      if new_size > @protocol_max_dynamic_table_size
        raise DecodingError.new("Dynamic table size update (#{new_size}) exceeds maximum (#{@protocol_max_dynamic_table_size})")
      end

      @max_dynamic_table_size = new_size
      evict_entries_if_needed
    end

    private def evict_entries_if_needed : Nil
      while @dynamic_table_size > @max_dynamic_table_size && !@dynamic_table.empty?
        evicted = @dynamic_table.pop
        @dynamic_table_size -= (evicted[0].bytesize + evicted[1].bytesize + 32)
      end
    end
  end
end
