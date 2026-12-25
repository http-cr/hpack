module Hpack
  # Capacity of both dynamic tables when an HTTP/2 connection starts, and the
  # initial value of `SETTINGS_HEADER_TABLE_SIZE` (RFC 9113 Section 6.5.2).
  INITIAL_TABLE_SIZE = 4096_i64

  # :nodoc:
  def self.table_size(size : Int) : Int64
    return size.to_i64 if 0 <= size <= UInt32::MAX
    raise ArgumentError.new("Table size must be in 0..#{UInt32::MAX}, got #{size}")
  end
end
