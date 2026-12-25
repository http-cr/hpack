require "./header_field"

module Hpack
  # :nodoc:
  #
  # The static table (RFC 7541 Appendix A). Wire indices start at 1.
  module StaticTable
    private FIELDS = {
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
    }.map { |(name, value)| HeaderField.new(name, value) }.to_a

    # Number of entries, and the highest static index.
    SIZE = 61

    # Entries with the same name are adjacent, so the first index is enough to
    # find all of them.
    private FIRST_INDEX = begin
      indexes = {} of String => Int32
      FIELDS.each_with_index(1) { |field, index| indexes.put_if_absent(field.name, index) }
      indexes
    end

    # Returns the field at `index`, which must be in `1..SIZE`.
    def self.[](index : Int) : HeaderField
      FIELDS[index - 1]
    end

    # Returns the lowest index whose name is `name`.
    def self.name_index(name : String) : Int32?
      FIRST_INDEX[name]?
    end

    # Returns the index of the entry with `value`, searching the entries that
    # share the name at `name_index`.
    def self.exact_index(name_index : Int32, value : String) : Int32?
      fields = FIELDS
      name = fields[name_index - 1].name
      while (field = fields[name_index - 1]?) && field.name == name
        return name_index if field.value == value
        name_index += 1
      end
    end
  end
end
