module Hpack
  # Base class of every error raised by this shard, except `ArgumentError` for
  # invalid configuration values.
  #
  # The subclasses separate the two outcomes HTTP/2 distinguishes:
  #
  # - `DecodingError` means the compression state is lost. The connection must be
  #   closed with `COMPRESSION_ERROR`.
  # - `MalformedHeaderError` and `HeaderListTooLargeError` concern one message.
  #   The compression state is intact and the connection can continue.
  class Error < Exception
  end
end
