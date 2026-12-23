require "deque"
require "http/headers"
require "io"
require "./error"
require "./huffman"
require "./decoder"

module Hpack
  # HPACK (Header Compression for HTTP/2) encoder
  # Implements RFC 7541: https://tools.ietf.org/html/rfc7541
  class Encoder
    # Static table from RFC 7541 Appendix A (same as Decoder)
    STATIC_TABLE = Decoder::STATIC_TABLE

    # Precomputed O(1) lookup tables for the static table
    private STATIC_EXACT_INDEX = begin
      map = Hash(Tuple(String, String), Int32).new(initial_capacity: STATIC_TABLE.size)
      STATIC_TABLE.each_with_index do |entry, i|
        map[entry] = i + 1 unless map.has_key?(entry)
      end
      map
    end

    private STATIC_NAME_INDEX = begin
      map = Hash(String, Int32).new(initial_capacity: STATIC_TABLE.size)
      STATIC_TABLE.each_with_index do |entry, i|
        map[entry[0]] = i + 1 unless map.has_key?(entry[0])
      end
      map
    end

    # RFC 7541 Section 7.1.3: Sensitive headers that should never be indexed
    SENSITIVE_HEADERS = Set{
      "authorization",
      "cookie",
      "set-cookie",
    }

    getter dynamic_table_size : Int32
    getter max_dynamic_table_size : Int32
    property? use_huffman : Bool

    @dynamic_table : Deque(Tuple(String, String))
    @sensitive_headers : Set(String)
    @pending_size_update : Int32?
    @min_pending_size_update : Int32?

    # Create a new HPACK encoder
    #
    # - max_dynamic_table_size: Maximum size of the dynamic table (default: 4096)
    # - use_huffman: Whether to use Huffman encoding for strings (default: true)
    # - sensitive_headers: Additional headers to never index (default: empty)
    def initialize(@max_dynamic_table_size : Int32 = 4096, @use_huffman : Bool = true, sensitive_headers : Set(String) = Set(String).new)
      @dynamic_table = Deque(Tuple(String, String)).new
      @dynamic_table_size = 0
      @sensitive_headers = sensitive_headers.empty? ? SENSITIVE_HEADERS : (SENSITIVE_HEADERS + sensitive_headers)
      @pending_size_update = nil
      @min_pending_size_update = nil
    end

    # Encode headers (Hash) to HPACK format
    def encode(headers : Hash(String, String)) : Bytes
      io = IO::Memory.new
      encode(headers, io)
      io.to_slice
    end

    # Encode headers (Hash) to HPACK format and write to IO
    def encode(headers : Hash(String, String), io : IO) : Nil
      emit_pending_size_updates(io)
      headers.each do |name, value|
        encode_header(name, value, io)
      end
    end

    # Encode ordered header pairs (preserves duplicates like `set-cookie`) to HPACK format
    def encode(headers : Enumerable(Tuple(String, String))) : Bytes
      io = IO::Memory.new
      encode(headers, io)
      io.to_slice
    end

    # Encode ordered header pairs to HPACK format and write to IO
    def encode(headers : Enumerable(Tuple(String, String)), io : IO) : Nil
      emit_pending_size_updates(io)
      headers.each do |name, value|
        encode_header(name, value, io)
      end
    end

    # Encode `HTTP::Headers` (emitting pseudo-headers first, then regular headers lowercased).
    def encode(headers : HTTP::Headers) : Bytes
      io = IO::Memory.new
      encode(headers, io)
      io.to_slice
    end

    # Encode `HTTP::Headers` directly to `io` (emitting pseudo-headers first per RFC 9113 §8.3).
    def encode(headers : HTTP::Headers, io : IO) : Nil
      emit_pending_size_updates(io)
      headers.each do |name, values|
        next unless name.starts_with?(':')
        lower = ascii_downcase(name)
        values.each { |value| encode_header(lower, value, io) }
      end
      headers.each do |name, values|
        next if name.starts_with?(':')
        lower = ascii_downcase(name)
        values.each { |value| encode_header(lower, value, io) }
      end
    end

    private def ascii_downcase(str : String) : String
      str.each_byte do |byte|
        return str.downcase if byte >= 'A'.ord && byte <= 'Z'.ord
      end
      str
    end

    # Queues a Dynamic Table Size Update instruction to be emitted at the start of the next `#encode` call
    # per RFC 7541 Section 4.2.
    def update_max_table_size(size : Int32) : Nil
      raise Error.new("Invalid dynamic table size: #{size}") if size < 0
      @max_dynamic_table_size = size
      evict_entries_if_needed

      if min_pending = @min_pending_size_update
        @min_pending_size_update = size if size < min_pending
      else
        @min_pending_size_update = size
      end
      @pending_size_update = size
    end

    # Alias for `#update_max_table_size`
    def max_table_size=(size : Int32) : Nil
      update_max_table_size(size)
    end

    # Encode dynamic table size update (Section 6.3)
    # Format: 001xxxxx
    def encode_dynamic_table_size_update(size : Int32, io : IO) : Nil
      raise Error.new("Invalid dynamic table size: #{size}") if size < 0
      encode_integer(size, 5, 0x20, io)
      @max_dynamic_table_size = size
      evict_entries_if_needed
      @pending_size_update = nil
      @min_pending_size_update = nil
    end

    private def emit_pending_size_updates(io : IO) : Nil
      return unless pending = @pending_size_update

      if min_pending = @min_pending_size_update
        if min_pending < pending
          encode_integer(min_pending, 5, 0x20, io)
        end
      end
      encode_integer(pending, 5, 0x20, io)

      @pending_size_update = nil
      @min_pending_size_update = nil
    end

    # Encode a single header field
    private def encode_header(name : String, value : String, io : IO, incremental : Bool = true) : Nil
      # RFC 9113 Section 8.2.1: Header field names MUST be lowercase
      validate_header_name(name)

      # RFC 7541 Section 7.1.3: Sensitive headers should never be indexed
      # Name is already validated to be lowercase, so no downcase allocation needed.
      is_sensitive = @sensitive_headers.includes?(name)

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

      name = lookup_table(name_index)[0]
      add_to_dynamic_table(name, value)
    end

    # Encode literal header with incremental indexing (Section 6.2.1)
    # Format: 01xxxxxx (name_index = 0, followed by literal name)
    private def encode_literal_with_indexing(name_index : Int32, name : String, value : String, io : IO) : Nil
      encode_integer(name_index, 6, 0x40, io)
      encode_string(name, io)
      encode_string(value, io)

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

    # Encode an integer with prefix (Section 5.1)
    private def encode_integer(value : Int32, prefix_bits : Int32, prefix : UInt8, io : IO) : Nil
      max_prefix = (1 << prefix_bits) - 1

      if value < max_prefix
        io.write_byte(prefix | value.to_u8)
      else
        io.write_byte(prefix | max_prefix.to_u8)
        value -= max_prefix

        while value >= 128
          io.write_byte(((value & 0x7F) | 0x80).to_u8)
          value >>= 7
        end
        io.write_byte(value.to_u8)
      end
    end

    # Encode a string (Section 5.2)
    private def encode_string(str : String, io : IO) : Nil
      if @use_huffman && !str.empty?
        huff_size = Huffman.encoded_size(str)
        if huff_size < str.bytesize
          encode_integer(huff_size, 7, 0x80, io)
          Huffman.encode(str, io)
          return
        end
      end

      encode_integer(str.bytesize, 7, 0x00, io)
      io.write(str.to_slice)
    end

    # Find exact match in static or dynamic table
    private def find_indexed_header(name : String, value : String) : Int32?
      if static_idx = STATIC_EXACT_INDEX[{name, value}]?
        return static_idx
      end

      @dynamic_table.each_with_index do |entry, index|
        if entry[0] == name && entry[1] == value
          return STATIC_TABLE.size + index + 1
        end
      end

      nil
    end

    # Find name match in static or dynamic table
    private def find_indexed_name(name : String) : Int32?
      if static_idx = STATIC_NAME_INDEX[name]?
        return static_idx
      end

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
        STATIC_TABLE.unsafe_fetch(index - 1)
      else
        dynamic_index = index - STATIC_TABLE.size - 1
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

      return if entry_size > @max_dynamic_table_size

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

    # Validate header name contains no ASCII uppercase characters (RFC 9113 Section 8.2.1)
    private def validate_header_name(name : String) : Nil
      name.each_byte do |byte|
        if byte >= 'A'.ord && byte <= 'Z'.ord
          raise Error.new("Invalid header name: contains uppercase character '#{byte.chr}' (RFC 9113 requires lowercase)")
        end
      end
    end
  end
end
