require "./error"

module Hpack
  # Raised by `Decoder#decode` when a header list is larger than
  # `Decoder#max_header_list_size`.
  #
  # The decoder has processed the whole block, so its compression state is intact.
  # Only the stream has to be refused, for example with a 431 response.
  #
  # ```
  # encoder = Hpack::Encoder.new
  # decoder = Hpack::Decoder.new(max_header_list_size: 100)
  # begin
  #   decoder.decode(encoder.encode({"x-long" => "v" * 200}))
  # rescue ex : Hpack::HeaderListTooLargeError
  #   ex.message # => "Header list is larger than 100 bytes"
  # end
  # ```
  class HeaderListTooLargeError < Error
  end
end
