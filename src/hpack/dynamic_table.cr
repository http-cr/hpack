require "deque"
require "./header_field"

module Hpack
  # :nodoc:
  #
  # The dynamic table (RFC 7541 Section 2.3.2): a FIFO of fields bounded by their
  # total `HeaderField#size`. Position 0 is the newest entry.
  class DynamicTable
    include Indexable(HeaderField)

    # Sum of the sizes of all entries.
    getter bytesize : Int64 = 0_i64

    # Upper bound of `#bytesize`.
    getter capacity : Int64

    def initialize(@capacity : Int64)
      @fields = Deque(HeaderField).new
    end

    # Number of entries.
    def size : Int32
      @fields.size
    end

    def unsafe_fetch(index : Int) : HeaderField
      @fields.unsafe_fetch(index)
    end

    # Changes the capacity and evicts the oldest entries that no longer fit.
    def capacity=(@capacity : Int64) : Int64
      evict_to(@capacity)
      @capacity
    end

    # Adds *field* as the newest entry, evicting old ones to make room. A field
    # larger than the capacity empties the table and is not added
    # (RFC 7541 Section 4.4).
    def add(field : HeaderField) : Nil
      evict_to(@capacity - field.size)
      return if field.size > @capacity
      @fields.unshift(field)
      @bytesize += field.size
    end

    private def evict_to(limit : Int64) : Nil
      while @bytesize > limit && (field = @fields.pop?)
        @bytesize -= field.size
        evicted(field)
      end
    end

    # Called with each evicted field, after its removal.
    protected def evicted(field : HeaderField) : Nil
    end
  end
end
