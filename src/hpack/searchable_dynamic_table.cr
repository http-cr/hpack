require "./dynamic_table"

module Hpack
  # :nodoc:
  #
  # A dynamic table that finds the position of a field or name without scanning.
  #
  # Entries are numbered in insertion order. The hashes hold the number of the
  # newest entry for each key, from which the current position follows.
  class SearchableDynamicTable < DynamicTable
    @added = 0_i64

    def initialize(capacity : Int64)
      super
      @exact = {} of {String, String} => Int64
      @names = {} of String => Int64
    end

    def add(field : HeaderField) : Nil
      super
      return if field.size > capacity
      @exact[field.to_tuple] = @added
      @names[field.name] = @added
      @added += 1
    end

    # Position of the newest entry equal to *field* in name and value.
    def position(field : HeaderField) : Int32?
      position_of(@exact[field.to_tuple]?)
    end

    # Position of the newest entry with *name*.
    def name_position(name : String) : Int32?
      position_of(@names[name]?)
    end

    protected def evicted(field : HeaderField) : Nil
      number = @added - size - 1
      key = field.to_tuple
      @exact.delete(key) if @exact[key]? == number
      @names.delete(field.name) if @names[field.name]? == number
    end

    private def position_of(number : Int64?) : Int32?
      (@added - 1 - number).to_i32 if number
    end
  end
end
