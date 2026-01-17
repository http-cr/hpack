require "io"

module Hpack
  # HPACK (Header Compression for HTTP/2) encoder
  # Implements RFC 7541: https://tools.ietf.org/html/rfc7541
  class Encoder
    # Static table from RFC 7541 Appendix A (same as Decoder)
    STATIC_TABLE = Decoder::STATIC_TABLE

    # RFC 7541 Section 7.1.3: Sensitive headers that should never be indexed
    SENSITIVE_HEADERS = Set{
      "authorization",
      "cookie",
      "set-cookie",
    }

    @dynamic_table : Array(Tuple(String, String))
    @dynamic_table_size : Int32
    @max_dynamic_table_size : Int32
    @use_huffman : Bool
    @sensitive_headers : Set(String)

    # Create a new HPACK encoder
    #
    # - max_dynamic_table_size: Maximum size of the dynamic table (default: 4096)
    # - use_huffman: Whether to use Huffman encoding for strings (default: true)
    # - sensitive_headers: Additional headers to never index (default: empty)
    def initialize(@max_dynamic_table_size : Int32 = 4096, @use_huffman : Bool = true, sensitive_headers : Set(String) = Set(String).new)
      @dynamic_table = [] of Tuple(String, String)
      @dynamic_table_size = 0
      @sensitive_headers = SENSITIVE_HEADERS + sensitive_headers
    end

    # Encode headers to HPACK format
    #
    # ```
    # encoder = Hpack::Encoder.new
    # headers = {":method" => "GET", ":path" => "/"}
    # encoded = encoder.encode(headers)
    # ```
    def encode(headers : Hash(String, String)) : Bytes
      io = IO::Memory.new
      encode(headers, io)
      io.to_slice
    end

    # Encode headers to HPACK format and write to IO
    #
    # ```
    # encoder = Hpack::Encoder.new
    # io = IO::Memory.new
    # encoder.encode(headers, io)
    # ```
    def encode(headers : Hash(String, String), io : IO) : Nil
      headers.each do |name, value|
        encode_header(name, value, io)
      end
    end

    # Update the maximum dynamic table size
    #
    # ```
    # encoder.update_max_table_size(8192)
    # ```
    def update_max_table_size(size : Int32) : Nil
      @max_dynamic_table_size = size
      evict_entries_if_needed
    end

    # Encode a single header field
    private def encode_header(name : String, value : String, io : IO, incremental : Bool = true) : Nil
      # RFC 7540 Section 8.1.2: Header field names MUST be lowercase
      validate_header_name(name)

      # RFC 7541 Section 7.1.3: Sensitive headers should never be indexed
      is_sensitive = @sensitive_headers.includes?(name.downcase)

      # Try to find in static or dynamic table
      if index = find_indexed_header(name, value)
        # Indexed Header Field Representation (Section 6.1)
        encode_indexed_header(index, io)
      elsif index = find_indexed_name(name)
        # Literal Header Field with Indexed Name (Section 6.2)
        if is_sensitive
          encode_literal_never_indexed(index, value, io)
        elsif incremental
          encode_literal_with_indexing(index, value, io)
        else
          encode_literal_without_indexing(index, value, io)
        end
      else
        # Literal Header Field with New Name (Section 6.2)
        if is_sensitive
          encode_literal_never_indexed(0, name, value, io)
        elsif incremental
          encode_literal_with_indexing(0, name, value, io)
        else
          encode_literal_without_indexing(0, name, value, io)
        end
      end
    end

    # Encode indexed header field (Section 6.1)
    # Format: 1xxxxxxx
    private def encode_indexed_header(index : Int32, io : IO) : Nil
      encode_integer(index, 7, 0x80, io)
    end

    # Encode literal header with incremental indexing (Section 6.2.1)
    # Format: 01xxxxxx
    private def encode_literal_with_indexing(name_index : Int32, value : String, io : IO) : Nil
      encode_integer(name_index, 6, 0x40, io)
      encode_string(value, io)

      # Add to dynamic table
      name = if name_index > 0
               lookup_table(name_index)[0]
             else
               # This shouldn't happen in this overload
               raise "Invalid state: name_index is 0 but no name provided"
             end
      add_to_dynamic_table(name, value)
    end

    # Encode literal header with incremental indexing (Section 6.2.1)
    # Format: 01xxxxxx (name_index = 0, followed by literal name)
    private def encode_literal_with_indexing(name_index : Int32, name : String, value : String, io : IO) : Nil
      encode_integer(name_index, 6, 0x40, io)
      encode_string(name, io)
      encode_string(value, io)

      # Add to dynamic table
      add_to_dynamic_table(name, value)
    end

    # Encode literal header without indexing (Section 6.2.2)
    # Format: 0000xxxx
    private def encode_literal_without_indexing(name_index : Int32, value : String, io : IO) : Nil
      encode_integer(name_index, 4, 0x00, io)
      encode_string(value, io)
    end

    # Encode literal header without indexing (Section 6.2.2)
    # Format: 0000xxxx (name_index = 0, followed by literal name)
    private def encode_literal_without_indexing(name_index : Int32, name : String, value : String, io : IO) : Nil
      encode_integer(name_index, 4, 0x00, io)
      encode_string(name, io)
      encode_string(value, io)
    end

    # Encode literal header never indexed (Section 6.2.3)
    # Format: 0001xxxx
    private def encode_literal_never_indexed(name_index : Int32, value : String, io : IO) : Nil
      encode_integer(name_index, 4, 0x10, io)
      encode_string(value, io)
    end

    # Encode literal header never indexed (Section 6.2.3)
    # Format: 0001xxxx (name_index = 0, followed by literal name)
    private def encode_literal_never_indexed(name_index : Int32, name : String, value : String, io : IO) : Nil
      encode_integer(name_index, 4, 0x10, io)
      encode_string(name, io)
      encode_string(value, io)
    end

    # Encode dynamic table size update (Section 6.3)
    # Format: 001xxxxx
    def encode_dynamic_table_size_update(size : Int32, io : IO) : Nil
      encode_integer(size, 5, 0x20, io)
      update_max_table_size(size)
    end

    # Encode an integer with prefix (Section 5.1)
    private def encode_integer(value : Int32, prefix_bits : Int32, prefix : UInt8, io : IO) : Nil
      max_prefix = (1 << prefix_bits) - 1

      if value < max_prefix
        io.write_byte(prefix | value.to_u8)
      else
        # Write first byte with all prefix bits set
        io.write_byte(prefix | max_prefix.to_u8)
        value -= max_prefix

        # Write continuation bytes
        while value >= 128
          io.write_byte(((value % 128) + 128).to_u8)
          value //= 128
        end
        io.write_byte(value.to_u8)
      end
    end

    # Encode a string (Section 5.2)
    private def encode_string(str : String, io : IO) : Nil
      # Decide whether to use Huffman encoding
      use_huffman = @use_huffman && Huffman.should_encode?(str)

      if use_huffman
        encoded = Huffman.encode(str)
        # String length with Huffman bit set
        encode_integer(encoded.size, 7, 0x80, io)
        io.write(encoded)
      else
        # String length without Huffman bit
        encode_integer(str.bytesize, 7, 0x00, io)
        io.write(str.to_slice)
      end
    end

    # Find exact match in static or dynamic table
    private def find_indexed_header(name : String, value : String) : Int32?
      # Search static table
      STATIC_TABLE.each_with_index do |entry, index|
        if entry[0] == name && entry[1] == value
          return index + 1
        end
      end

      # Search dynamic table
      @dynamic_table.each_with_index do |entry, index|
        if entry[0] == name && entry[1] == value
          return STATIC_TABLE.size + index + 1
        end
      end

      nil
    end

    # Find name match in static or dynamic table
    private def find_indexed_name(name : String) : Int32?
      # Search static table
      STATIC_TABLE.each_with_index do |entry, index|
        if entry[0] == name
          return index + 1
        end
      end

      # Search dynamic table
      @dynamic_table.each_with_index do |entry, index|
        if entry[0] == name
          return STATIC_TABLE.size + index + 1
        end
      end

      nil
    end

    # Lookup header from static or dynamic table
    private def lookup_table(index : Int32) : Tuple(String, String)
      if index <= STATIC_TABLE.size
        STATIC_TABLE[index - 1]
      else
        dynamic_index = index - STATIC_TABLE.size - 1
        @dynamic_table[dynamic_index]
      end
    end

    # Add entry to dynamic table
    private def add_to_dynamic_table(name : String, value : String) : Nil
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

    # Evict entries if current size exceeds maximum
    private def evict_entries_if_needed : Nil
      while @dynamic_table_size > @max_dynamic_table_size && !@dynamic_table.empty?
        evicted = @dynamic_table.pop
        @dynamic_table_size -= (evicted[0].bytesize + evicted[1].bytesize + 32)
      end
    end

    # Validate header name is lowercase (RFC 7540 Section 8.1.2)
    private def validate_header_name(name : String) : Nil
      name.each_char do |char|
        if char.uppercase?
          raise "Invalid header name: contains uppercase character '#{char}' (RFC 7540 requires lowercase)"
        end
      end
    end
  end
end
