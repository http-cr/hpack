require "spec"
require "../src/hpack"

def field(name, value, sensitive = false)
  Hpack::HeaderField.new(name, value, sensitive)
end

def tuples(fields : Array(Hpack::HeaderField))
  fields.map(&.to_tuple)
end

# Encodes a literal with incremental indexing and a new name, without Huffman.
def indexed_literal(name : String, value : String) : Bytes
  Bytes[0x40, name.bytesize] + name.to_slice + Bytes[value.bytesize] + value.to_slice
end
