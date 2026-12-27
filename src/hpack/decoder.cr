require "./block_reader"
require "./decoding_error"
require "./dynamic_table"
require "./header_field"
require "./header_list_too_large_error"
require "./static_table"
require "./table_size"

module Hpack
  # Decodes the header blocks of one direction of one HTTP/2 connection.
  #
  # Every block received on the connection must be decoded, in order, including
  # blocks for streams that were reset or refused. Skipping one corrupts the
  # headers of later requests.
  #
  # ```
  # encoder = Hpack::Encoder.new
  # decoder = Hpack::Decoder.new
  #
  # block = encoder.encode([{":status", "200"}, {"set-cookie", "a=1"}, {"set-cookie", "b=2"}])
  # decoder.decode(block).map(&.to_tuple)
  # # => [{":status", "200"}, {"set-cookie", "a=1"}, {"set-cookie", "b=2"}]
  # ```
  #
  # ### Limits
  #
  # The dynamic table never holds more than `#max_table_size` bytes. A single
  # block can refer to a large table entry many times, so `#max_header_list_size`
  # bounds the decoded result. The caller has to bound the size of the block itself.
  #
  # ### Concurrency
  #
  # A decoder is not thread-safe: calls that can run in parallel must be serialized.
  # `#decode` never switches fibers. Different decoders share only constants and
  # can be used in parallel.
  class Decoder
    # Default for `#max_header_list_size`: 64 KiB.
    DEFAULT_MAX_HEADER_LIST_SIZE = 65_536

    # RFC 7541 Section 4.2: the smallest size since the last block, then the final one.
    private MAX_SIZE_UPDATES = 2

    # The `SETTINGS_HEADER_TABLE_SIZE` value in force for the peer's encoder.
    getter max_table_size : Int64 = INITIAL_TABLE_SIZE

    # Largest accepted header list, counted as the sum of `HeaderField#size`, or
    # `nil` for no limit. This is what HTTP/2 advertises as
    # `SETTINGS_MAX_HEADER_LIST_SIZE`.
    getter max_header_list_size : Int64?

    # Whether `#decode` raises `MalformedHeaderError` for blocks with an invalid
    # field. If `false`, the caller must check `HeaderField#valid?` itself before
    # using or forwarding a field.
    getter? validate : Bool

    # The limit that the next block must acknowledge with a table size update.
    @required_update : Int64?

    # Set while decoding, and left set by a `DecodingError`.
    @broken = false

    # Creates a decoder with an empty dynamic table of 4,096 bytes, as HTTP/2
    # prescribes for new connections. Use `#max_table_size=` to change that.
    #
    # Raises `ArgumentError` if *max_header_list_size* is negative or exceeds
    # `Int64::MAX`.
    def initialize(*, max_header_list_size : Int? = DEFAULT_MAX_HEADER_LIST_SIZE, @validate : Bool = true)
      @table = DynamicTable.new(INITIAL_TABLE_SIZE)
      @max_header_list_size = nil
      self.max_header_list_size = max_header_list_size
    end

    # Sets `#max_header_list_size`. Raises `ArgumentError` if *size* is negative
    # or exceeds `Int64::MAX`.
    def max_header_list_size=(size : Int?) : Int64?
      if size
        raise ArgumentError.new("Header list size must be non-negative, got #{size}") if size < 0
        raise ArgumentError.new("Header list size exceeds #{Int64::MAX}, got #{size}") if size > Int64::MAX
        @max_header_list_size = size.to_i64
      else
        @max_header_list_size = nil
      end
    end

    # Bytes used by the dynamic table, counted as the sum of `HeaderField#size`.
    def dynamic_table_size : Int64
      @table.bytesize
    end

    # Bytes the dynamic table may currently use. The peer's encoder chooses this
    # value, up to `#max_table_size`.
    def dynamic_table_capacity : Int64
      @table.capacity
    end

    # Applies a new `SETTINGS_HEADER_TABLE_SIZE`. Call this when the peer
    # acknowledges the setting, not when it is sent.
    #
    # If this lowers `#dynamic_table_capacity`, the next block must start with a
    # table size update that respects the new limit (RFC 9113 Section 4.3.1), and
    # `#decode` raises `DecodingError` if it does not.
    #
    # Raises `ArgumentError` unless *size* is in `0..UInt32::MAX`.
    #
    # ```
    # decoder = Hpack::Decoder.new
    # decoder.max_table_size = 0
    # decoder.decode(Bytes[0x20, 0x82]).map(&.to_tuple) # => [{":method", "GET"}]
    # ```
    def max_table_size=(size : Int) : Int64
      size = Hpack.table_size(size)
      if size < @table.capacity
        @table.capacity = size
        @required_update = size
      end
      @max_table_size = size
    end

    # Decodes one complete header block, which is the concatenated payload of a
    # HEADERS or PUSH_PROMISE frame and its CONTINUATION frames.
    #
    # Fields are returned in wire order with duplicates preserved. Note that
    # HTTP/2 clients may split `cookie` into several fields, to be joined with
    # `"; "` (RFC 9113 Section 8.2.3).
    #
    # Raises:
    # - `DecodingError` if the block violates RFC 7541. Close the connection; the
    #   decoder raises on every later call.
    # - `MalformedHeaderError` if a field is invalid and `#validate?` is set, or
    #   `HeaderListTooLargeError` if `#max_header_list_size` is exceeded. The block
    #   was processed completely, so the decoder can continue with the next one.
    def decode(block : Bytes) : Array(HeaderField)
      raise DecodingError.new("Decoder is unusable after an earlier error") if @broken
      @broken = true

      reader = BlockReader.new(block)
      fields = Array(HeaderField).new(Math.min(block.size, 16))
      list_size = 0_i64
      problem = nil

      read_size_updates(reader)
      while first_byte = reader.peek?
        field = read_field(reader, first_byte)
        next if problem

        list_size += field.size
        if (limit = @max_header_list_size) && list_size > limit
          problem = HeaderListTooLargeError.new("Header list is larger than #{limit} bytes")
        elsif @validate && !field.valid?
          problem = field
        else
          fields << field
        end
      end

      @broken = false
      case problem
      in Nil         then fields
      in HeaderField then problem.validate!; fields
      in Exception   then raise problem
      end
    end

    private def read_size_updates(reader : BlockReader) : Nil
      count = 0
      while reader.peek?.try { |byte| size_update?(byte) }
        count += 1
        raise DecodingError.new("More than #{MAX_SIZE_UPDATES} table size updates") if count > MAX_SIZE_UPDATES

        size = reader.read_integer(5)
        limit = @required_update || @max_table_size
        raise DecodingError.new("Table size update to #{size} exceeds the limit of #{limit}") if size > limit
        @required_update = nil
        @table.capacity = size
      end
      raise DecodingError.new("Missing table size update after the limit was reduced") if @required_update
    end

    private def size_update?(byte : UInt8) : Bool
      byte & 0xe0 == 0x20
    end

    private def read_field(reader : BlockReader, first_byte : UInt8) : HeaderField
      if first_byte >= 0x80
        lookup(reader.read_integer(7))
      elsif first_byte >= 0x40
        field = read_literal(reader, prefix_bits: 6, sensitive: false)
        @table.add(field)
        field
      elsif size_update?(first_byte)
        raise DecodingError.new("Table size update after a header field")
      else
        read_literal(reader, prefix_bits: 4, sensitive: first_byte >= 0x10)
      end
    end

    private def read_literal(reader : BlockReader, prefix_bits : Int32, sensitive : Bool) : HeaderField
      index = reader.read_integer(prefix_bits)
      if index == 0
        HeaderField.new(reader.read_string, reader.read_string, sensitive)
      else
        referenced = lookup(index)
        HeaderField.new(referenced.name, reader.read_string, sensitive, valid_name: referenced.valid_name?)
      end
    end

    private def lookup(index : Int64) : HeaderField
      raise DecodingError.new("Invalid index: 0") if index == 0
      return StaticTable[index] if index <= StaticTable::SIZE
      @table[index - StaticTable::SIZE - 1]? ||
        raise DecodingError.new("Invalid index: #{index} (highest is #{StaticTable::SIZE + @table.size})")
    end
  end
end
