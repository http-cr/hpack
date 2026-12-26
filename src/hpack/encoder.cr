require "http/headers"
require "./header_field"
require "./huffman"
require "./searchable_dynamic_table"
require "./static_table"
require "./table_size"

module Hpack
  # Encodes the header blocks of one direction of one HTTP/2 connection.
  #
  # Every block returned by `#encode` must be sent, in order. The encoder has
  # already recorded its fields as known to the peer, so discarding a block
  # corrupts the headers of later requests.
  #
  # ```
  # encoder = Hpack::Encoder.new
  # encoder.encode({":method" => "GET", ":path" => "/"}) # => Bytes[0x82, 0x84]
  # ```
  #
  # ### Sensitive fields
  #
  # Fields marked `HeaderField#sensitive?`, and those whose name is in
  # `#sensitive_headers`, are encoded as never-indexed literals. This keeps an
  # attacker who can add headers to a connection from guessing secrets by
  # observing the compressed size (RFC 7541 Section 7.1).
  #
  # ### Concurrency
  #
  # An encoder is not thread-safe: calls that can run in parallel must be
  # serialized, and blocks must reach the peer in the order they were encoded.
  # Different encoders share only constants and can be used in parallel.
  class Encoder
    # Names that every encoder treats as sensitive.
    SENSITIVE_HEADERS = Set{"authorization", "cookie", "proxy-authorization", "set-cookie"}

    # Upper bound on the dynamic table chosen by this side. The peer can lower
    # `#dynamic_table_capacity` below it but not raise it above.
    getter max_table_size : Int64

    # The peer's `SETTINGS_HEADER_TABLE_SIZE`.
    getter peer_max_table_size : Int64 = INITIAL_TABLE_SIZE

    # Lowercase names whose fields are always encoded as never indexed.
    getter sensitive_headers : Set(String)

    # Whether strings are Huffman-encoded when that makes them shorter.
    property? huffman : Bool

    # Header lists that could exceed the maximum size of `Bytes` are refused.
    private MAX_LIST_SIZE = Int32::MAX - 100

    # Smallest capacity since the last block, if the capacity changed.
    @unsent_minimum : Int64?

    # Creates an encoder with an empty dynamic table.
    #
    # - *max_table_size* limits the memory of the dynamic table, whatever the peer
    #   allows. Values above 4,096 take effect once `#peer_max_table_size=` permits.
    #   Raises `ArgumentError` unless it is in `0..UInt32::MAX`.
    # - *huffman* sets `#huffman?`.
    # - *sensitive_headers* are added to `SENSITIVE_HEADERS`. Case is ignored.
    #
    # ```
    # encoder = Hpack::Encoder.new(max_table_size: 1024, sensitive_headers: ["X-Api-Key"])
    # encoder.sensitive_headers.includes?("x-api-key") # => true
    # ```
    def initialize(*, max_table_size : Int = INITIAL_TABLE_SIZE, @huffman : Bool = true, sensitive_headers : Enumerable(String) = [] of String)
      @max_table_size = Hpack.table_size(max_table_size)
      @sensitive_headers = if sensitive_headers.empty?
                             SENSITIVE_HEADERS.dup
                           else
                             SENSITIVE_HEADERS + sensitive_headers.map(&.downcase).to_set
                           end
      @table = SearchableDynamicTable.new(INITIAL_TABLE_SIZE)
      update_capacity
    end

    # Bytes used by the dynamic table, counted as the sum of `HeaderField#size`.
    def dynamic_table_size : Int64
      @table.bytesize
    end

    # Bytes the dynamic table may use: the lower of `#max_table_size` and
    # `#peer_max_table_size`.
    def dynamic_table_capacity : Int64
      @table.capacity
    end

    # Applies the `SETTINGS_HEADER_TABLE_SIZE` received from the peer. Call this
    # when acknowledging the setting. The next block announces the change as
    # RFC 7541 Section 4.2 requires.
    #
    # Raises `ArgumentError` unless *size* is in `0..UInt32::MAX`.
    #
    # ```
    # encoder = Hpack::Encoder.new
    # encoder.peer_max_table_size = 0
    # encoder.encode({":method" => "GET"}) # => Bytes[0x20, 0x82]
    # ```
    def peer_max_table_size=(size : Int) : Int64
      @peer_max_table_size = Hpack.table_size(size)
      update_capacity
      @peer_max_table_size
    end

    # Encodes *fields* in the given order as one header block. Names must be
    # lowercase. The caller must put pseudo-headers first.
    #
    # Raises `MalformedHeaderError` if any field is not `HeaderField#valid?`, and
    # `ArgumentError` if the list is close to 2 GiB. In both cases the encoder is
    # unchanged and can be used again.
    #
    # ```
    # encoder = Hpack::Encoder.new(huffman: false)
    # encoder.encode([
    #   Hpack::HeaderField.new(":status", "200"),
    #   Hpack::HeaderField.new("etag", "x", sensitive: true),
    # ]) # => Bytes[0x88, 0x1f, 0x13, 0x01, 0x78]
    # ```
    def encode(fields : Enumerable({String, String}) | Enumerable(HeaderField) | Enumerable(HeaderField | {String, String})) : Bytes
      # Copied first, so that neither an invalid field nor an exception raised by
      # the enumerable can interrupt the encoding halfway.
      list = Array(HeaderField).new(fields.is_a?(Indexable) || fields.is_a?(Hash) ? fields.size : 0)
      fields.each { |field| list << checked(field) }
      encode_all(list)
    end

    # Encodes *pseudo_headers* followed by *headers* as one header block. Names in
    # `HTTP::Headers` are converted to lowercase, and each value becomes a field.
    # Leave out *pseudo_headers* for trailers.
    #
    # Connection-specific fields such as `Connection` are encoded like any other,
    # although HTTP/2 forbids them; the caller has to remove them.
    #
    # Raises like the other overload.
    #
    # ```
    # encoder = Hpack::Encoder.new
    # block = encoder.encode({":status" => "200"}, HTTP::Headers{"Vary" => ["a", "b"]})
    # Hpack::Decoder.new.decode(block).map(&.to_tuple)
    # # => [{":status", "200"}, {"vary", "a"}, {"vary", "b"}]
    # ```
    def encode(pseudo_headers : Enumerable({String, String}), headers : HTTP::Headers) : Bytes
      list = [] of HeaderField
      pseudo_headers.each { |field| list << checked(field) }
      headers.each do |name, values|
        name = name.downcase(:ascii)
        values.each { |value| list << checked({name, value}) }
      end
      encode_all(list)
    end

    # :ditto:
    def encode(headers : HTTP::Headers) : Bytes
      encode([] of {String, String}, headers)
    end

    private def checked(field : HeaderField) : HeaderField
      field.validate!
      field
    end

    private def checked(field : {String, String}) : HeaderField
      checked(HeaderField.new(*field))
    end

    # Once this starts to write, nothing may raise, as the table is updated along the
    # way.
    private def encode_all(fields : Array(HeaderField)) : Bytes
      # A field never takes more bytes than its `#size`.
      raise ArgumentError.new("Header list is too large") if fields.sum(0_i64, &.size) >= MAX_LIST_SIZE

      io = IO::Memory.new
      write_size_updates(io)
      fields.each { |field| write_field(io, field) }
      io.to_slice
    end

    private def update_capacity : Nil
      capacity = Math.min(@max_table_size, @peer_max_table_size)
      return if capacity == @table.capacity
      @table.capacity = capacity
      @unsent_minimum = Math.min(@unsent_minimum || capacity, capacity)
    end

    private def write_size_updates(io : IO) : Nil
      return unless minimum = @unsent_minimum
      write_integer(io, minimum, 5, 0x20) if minimum < @table.capacity
      write_integer(io, @table.capacity, 5, 0x20)
      @unsent_minimum = nil
    end

    private def write_field(io : IO, field : HeaderField) : Nil
      # Sensitive fields are never in the dynamic table, so a match there makes the
      # other checks unnecessary.
      if !field.sensitive? && (index = dynamic_index(@table.position(field)))
        return write_integer(io, index, 7, 0x80)
      end

      static_index = StaticTable.name_index(field.name)
      sensitive = field.sensitive? || @sensitive_headers.includes?(field.name)
      if !sensitive && static_index && (index = StaticTable.exact_index(static_index, field.value))
        return write_integer(io, index, 7, 0x80)
      end

      name_index = static_index || dynamic_index(@table.name_position(field.name)) || 0
      write_literal(io, field, name_index, sensitive)
    end

    private def write_literal(io : IO, field : HeaderField, name_index : Int32, sensitive : Bool) : Nil
      if sensitive
        write_integer(io, name_index, 4, 0x10)
      elsif field.size <= @table.capacity
        write_integer(io, name_index, 6, 0x40)
        @table.add(field)
      else
        # Indexing it would only empty the table.
        write_integer(io, name_index, 4, 0x00)
      end
      write_string(io, field.name) if name_index == 0
      write_string(io, field.value)
    end

    private def dynamic_index(position : Int32?) : Int32?
      position.try { |value| StaticTable::SIZE + 1 + value }
    end

    # RFC 7541 Section 5.1
    private def write_integer(io : IO, value : Int, prefix_bits : Int32, pattern : UInt8) : Nil
      mask = (1 << prefix_bits) - 1
      return io.write_byte(pattern | value.to_u8!) if value < mask

      io.write_byte(pattern | mask.to_u8!)
      value -= mask
      while value >= 0x80
        io.write_byte(value.to_u8! | 0x80)
        value >>= 7
      end
      io.write_byte(value.to_u8!)
    end

    # RFC 7541 Section 5.2
    private def write_string(io : IO, string : String) : Nil
      size = @huffman ? Huffman.encoded_size(string) : string.bytesize
      if size < string.bytesize
        write_integer(io, size, 7, 0x80)
        Huffman.encode(string, io)
      else
        write_integer(io, string.bytesize, 7, 0x00)
        io.write(string.to_slice)
      end
    end
  end
end
