require "./error"

module Hpack
  # Raised when a header block violates RFC 7541, for example with an index
  # outside the tables, a truncated string or a missing table size update.
  #
  # The dynamic table can no longer be trusted, so RFC 9113 Section 4.3 requires
  # the connection to be closed with `COMPRESSION_ERROR`. The `Decoder` that raised
  # this error refuses all further blocks.
  #
  # ```
  # begin
  #   Hpack::Decoder.new.decode(Bytes[0x80]) # index 0 does not exist
  # rescue ex : Hpack::DecodingError
  #   ex.message # => "Invalid index: 0"
  # end
  # ```
  class DecodingError < Error
  end
end
