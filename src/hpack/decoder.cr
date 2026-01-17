require "io"

module Hpack
  # HPACK (Header Compression for HTTP/2) decoder
  # Implements RFC 7541: https://tools.ietf.org/html/rfc7541
  class Decoder
    # Static table from RFC 7541 Appendix A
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

    @dynamic_table : Array(Tuple(String, String))
    @dynamic_table_size : Int32
    @max_dynamic_table_size : Int32

    def initialize(@max_dynamic_table_size : Int32 = 4096)
      @dynamic_table = [] of Tuple(String, String)
      @dynamic_table_size = 0
    end

    # Decode HPACK-encoded header block
    def decode(data : Bytes) : Hash(String, String)
      headers = {} of String => String
      io = IO::Memory.new(data)

      while io.pos < data.size
        byte = io.read_byte
        return headers if byte.nil?

        # Determine representation type from first bits
        if byte & 0x80 != 0
          # Indexed Header Field (1xxxxxxx)
          index = decode_integer(io, byte, 7)
          name, value = lookup_table(index)
          headers[name] = value
        elsif byte & 0xC0 == 0x40
          # Literal Header Field with Incremental Indexing (01xxxxxx)
          name, value = decode_literal_header(io, byte, 6, incremental: true)
          headers[name] = value
        elsif byte & 0xF0 == 0x00
          # Literal Header Field without Indexing (0000xxxx)
          name, value = decode_literal_header(io, byte, 4, incremental: false)
          headers[name] = value
        elsif byte & 0xF0 == 0x10
          # Literal Header Field Never Indexed (0001xxxx)
          name, value = decode_literal_header(io, byte, 4, incremental: false)
          headers[name] = value
        elsif byte & 0xE0 == 0x20
          # Dynamic Table Size Update (001xxxxx)
          new_size = decode_integer(io, byte, 5)
          update_dynamic_table_size(new_size)
        end
      end

      headers
    end

    # Decode integer with prefix bits
    private def decode_integer(io : IO, first_byte : UInt8, prefix_bits : Int32) : Int32
      max_prefix = (1 << prefix_bits) - 1
      value = (first_byte & max_prefix).to_i32

      if value < max_prefix
        return value
      end

      # Multi-byte integer
      # Limit continuation bytes to prevent DoS attacks
      max_continuation_bytes = 5 # Enough for 32-bit integers
      continuation_count = 0
      m = 0
      loop do
        byte = io.read_byte
        if byte.nil?
          raise "Incomplete integer encoding"
        end

        continuation_count += 1
        if continuation_count > max_continuation_bytes
          raise "Integer encoding exceeds maximum continuation bytes"
        end

        value += (byte & 0x7F) << m
        m += 7

        break if byte & 0x80 == 0
      end

      value
    end

    # Decode literal header field
    private def decode_literal_header(io : IO, first_byte : UInt8, prefix_bits : Int32, incremental : Bool) : Tuple(String, String)
      # Decode name
      name_index = decode_integer(io, first_byte, prefix_bits)

      name = if name_index == 0
               # Literal name
               decoded_name = decode_string(io)
               # RFC 7540 Section 8.1.2: Header field names MUST be lowercase
               validate_header_name(decoded_name)
               decoded_name
             else
               # Indexed name
               lookup_table(name_index)[0]
             end

      # Decode value
      value = decode_string(io)

      # Add to dynamic table if incremental
      if incremental
        add_to_dynamic_table(name, value)
      end

      {name, value}
    end

    # Decode string (with optional Huffman encoding)
    private def decode_string(io : IO) : String
      byte = io.read_byte
      return "" if byte.nil?

      huffman = (byte & 0x80) != 0
      length = decode_integer(io, byte, 7)

      string_bytes = Bytes.new(length)
      io.read_fully(string_bytes)

      if huffman
        decode_huffman(string_bytes)
      else
        String.new(string_bytes)
      end
    end

    # Decode Huffman-encoded string
    private def decode_huffman(data : Bytes) : String
      Huffman.decode(data)
    end

    # Lookup header from static or dynamic table
    private def lookup_table(index : Int32) : Tuple(String, String)
      # RFC 7541 Section 2.3.3: Indices start at 1
      if index < 1
        raise "Invalid index: #{index} (indices start at 1)"
      end

      if index <= STATIC_TABLE.size
        STATIC_TABLE[index - 1]
      else
        dynamic_index = index - STATIC_TABLE.size - 1
        # RFC 7541 Section 2.3.3: Validate index is within bounds
        if dynamic_index >= @dynamic_table.size
          raise "Index out of bounds: #{index} (max: #{STATIC_TABLE.size + @dynamic_table.size})"
        end
        @dynamic_table[dynamic_index]
      end
    end

    # Add entry to dynamic table
    private def add_to_dynamic_table(name : String, value : String)
      entry_size = name.bytesize + value.bytesize + 32 # RFC 7541: 32 bytes overhead

      # Evict entries if necessary
      while @dynamic_table_size + entry_size > @max_dynamic_table_size && !@dynamic_table.empty?
        evicted = @dynamic_table.pop
        @dynamic_table_size -= (evicted[0].bytesize + evicted[1].bytesize + 32)
      end

      # Don't add if entry is larger than max size
      return if entry_size > @max_dynamic_table_size

      # Add new entry at the beginning
      @dynamic_table.unshift({name, value})
      @dynamic_table_size += entry_size
    end

    # Validate header name is lowercase (RFC 7540 Section 8.1.2)
    private def validate_header_name(name : String) : Nil
      name.each_char do |char|
        if char.uppercase?
          raise "Invalid header name: contains uppercase character '#{char}' (RFC 7540 requires lowercase)"
        end
      end
    end

    # Update maximum dynamic table size
    private def update_dynamic_table_size(new_size : Int32)
      # RFC 7541 Section 4.2: Size update must not exceed protocol maximum
      # Validate that the size is reasonable (not negative, not excessively large)
      if new_size < 0
        raise "Invalid dynamic table size update: negative size (#{new_size})"
      end

      # Protect against unreasonably large table sizes (1GB limit)
      if new_size > 1_073_741_824
        raise "Invalid dynamic table size update: size too large (#{new_size})"
      end

      @max_dynamic_table_size = new_size

      # Evict entries if new size is smaller
      while @dynamic_table_size > @max_dynamic_table_size && !@dynamic_table.empty?
        evicted = @dynamic_table.pop
        @dynamic_table_size -= (evicted[0].bytesize + evicted[1].bytesize + 32)
      end
    end
  end
end
