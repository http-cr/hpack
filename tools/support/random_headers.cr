require "../../src/hpack"

# Generates header lists that exercise all representations: static and dynamic
# matches, repeated names, long and binary values, sensitive fields.
class RandomHeaders
  getter random : Random

  @names : Array(String)
  @values : Array(String)

  def initialize(@random : Random)
    @names = (1..Hpack::StaticTable::SIZE).map { |i| Hpack::StaticTable[i].name }.uniq! + (0..12).map { |i| "x-n#{i}" }
    @values = Array.new(16) { value(60) }
  end

  # Returns up to *max_size* valid fields.
  def fields(max_size : Int32 = 12) : Array(Hpack::HeaderField)
    Array.new(@random.rand(max_size + 1)) { field }
  end

  private def field : Hpack::HeaderField
    return Hpack::StaticTable[@random.rand(1..Hpack::StaticTable::SIZE)] if one_in?(5)
    name = one_in?(8) ? "x-#{@random.hex(@random.rand(10))}" : @names.sample(@random)
    value = one_in?(3) ? value(80) : @values.sample(@random)
    Hpack::HeaderField.new(name, value, sensitive: one_in?(10))
  end

  # A valid field value of up to *max_size* bytes, sometimes much longer.
  private def value(max_size : Int32) : String
    size = @random.rand(one_in?(20) ? max_size * 20 : max_size)
    binary = one_in?(3)
    bytes = Bytes.new(size) { binary ? @random.rand(256).to_u8 : @random.rand(97..122).to_u8 }
    bytes.map! { |byte| byte.in?(0, 10, 13) ? 0xff_u8 : byte }
    {0, -1}.each { |i| bytes[i] = 'v'.ord.to_u8 if bytes[i]?.in?(0x09, 0x20) }
    String.new(bytes)
  end

  private def one_in?(count : Int32) : Bool
    @random.rand(count) == 0
  end
end

# Compares the internal state of an encoder and the decoder reading its output.
module TableCheck
  def self.verify(encoder : Hpack::Encoder, decoder : Hpack::Decoder) : Nil
    verify(decoder)
    encoded = encoder.@table.map(&.to_tuple)
    decoded = decoder.@table.map(&.to_tuple)
    raise "Tables differ:\n#{encoded}\n#{decoded}" if encoded != decoded
    raise "Table sizes differ" if encoder.dynamic_table_size != decoder.dynamic_table_size
    raise "Capacities differ" if encoder.dynamic_table_capacity != decoder.dynamic_table_capacity
  end

  def self.verify(decoder : Hpack::Decoder) : Nil
    size = decoder.@table.sum(0_i64, &.size)
    raise "Wrong table size #{decoder.dynamic_table_size}, expected #{size}" if size != decoder.dynamic_table_size
    raise "Table exceeds its capacity" if size > decoder.dynamic_table_capacity
    raise "Capacity exceeds its limit" if decoder.dynamic_table_capacity > decoder.max_table_size
  end
end
