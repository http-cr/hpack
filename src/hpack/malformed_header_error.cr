require "./error"

module Hpack
  # Raised when a field violates the validity rules of RFC 9113 Section 8.2.1.
  # See `HeaderField#valid?` for the exact rules.
  #
  # Compression state is never affected. When a `Decoder` raises this error it has
  # processed the whole block, so only the stream has to be reset. When an
  # `Encoder` raises it, nothing was encoded and the encoder can be used again.
  #
  # ```
  # encoder = Hpack::Encoder.new
  # begin
  #   encoder.encode({"Content-Type" => "text/plain"})
  # rescue ex : Hpack::MalformedHeaderError
  #   ex.message # => "Invalid header name: \"Content-Type\""
  # end
  # ```
  class MalformedHeaderError < Error
  end
end
