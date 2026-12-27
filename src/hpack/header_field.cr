require "./malformed_header_error"

module Hpack
  # One header field: a name, a value, and whether the value is sensitive.
  #
  # `Decoder#decode` returns these and `Encoder#encode` accepts them, so an
  # intermediary that passes them through unchanged keeps the never-indexed
  # marking as RFC 7541 Section 6.2.3 requires.
  #
  # ```
  # field = Hpack::HeaderField.new("x-api-key", "secret", sensitive: true)
  # field.name       # => "x-api-key"
  # field.value      # => "secret"
  # field.sensitive? # => true
  # ```
  struct HeaderField
    # Bytes added to the name and value lengths by `#size`.
    OVERHEAD = 32

    # Lowercase `token` characters (RFC 9110 Section 5.6.2).
    private NAME_BYTES = Slice(Bool).new(256) do |byte|
      char = byte.unsafe_chr
      char.ascii_lowercase? || char.ascii_number? || "!#$%&'*+-.^_`|~".includes?(char)
    end

    # The field name. Pseudo-header names include their leading colon.
    getter name : String

    # The field value.
    getter value : String

    # Whether the field must never enter a compression table, here or at any
    # later hop. It is encoded as a never-indexed literal (RFC 7541 Section 7.1.3).
    getter? sensitive : Bool

    # Whether the field satisfies RFC 9113 Section 8.2.1:
    #
    # - The name is a non-empty lowercase `token`, optionally preceded by a single
    #   colon.
    # - The value contains no NUL, CR or LF, and does not start or end with a
    #   space or tab.
    #
    # Rules about whole messages are not covered: which pseudo-headers exist and
    # in what order, and which fields are connection-specific.
    #
    # ```
    # Hpack::HeaderField.new("accept", "*/*").valid?    # => true
    # Hpack::HeaderField.new("Accept", "*/*").valid?    # => false
    # Hpack::HeaderField.new("accept", "a\r\nb").valid? # => false
    # ```
    getter? valid : Bool

    # :nodoc:
    getter? valid_name : Bool

    # Creates a field. Any bytes are accepted; see `#valid?`.
    def initialize(@name : String, @value : String, @sensitive : Bool = false)
      @valid_name = HeaderField.valid_name?(@name)
      @valid = @valid_name && HeaderField.valid_value?(@value)
    end

    # :nodoc:
    def initialize(@name : String, @value : String, @sensitive : Bool, *, @valid_name : Bool)
      @valid = @valid_name && HeaderField.valid_value?(@value)
    end

    # Size of the field as RFC 7541 Section 4.1 and RFC 9113 Section 6.5.2 count
    # it: name length plus value length plus 32.
    #
    # ```
    # Hpack::HeaderField.new("custom-key", "custom-header").size # => 55
    # ```
    def size : Int64
      @name.bytesize.to_i64 + @value.bytesize + OVERHEAD
    end

    # Returns the name and value, dropping the sensitive marking.
    #
    # ```
    # Hpack::HeaderField.new("accept", "*/*").to_tuple # => {"accept", "*/*"}
    # ```
    def to_tuple : {String, String}
      {@name, @value}
    end

    # Raises `MalformedHeaderError` unless `#valid?`. The message never contains
    # the value, which may be secret.
    def validate! : Nil
      return if valid?
      if @valid_name
        raise MalformedHeaderError.new("Invalid value for header #{@name.inspect}")
      end
      raise MalformedHeaderError.new("Invalid header name: #{@name.inspect}")
    end

    # Hides the value of a sensitive field, so that it does not reach logs.
    #
    # ```
    # Hpack::HeaderField.new("authorization", "secret", sensitive: true).inspect
    # # => "Hpack::HeaderField(\"authorization\": [sensitive])"
    # ```
    def inspect(io : IO) : Nil
      io << "Hpack::HeaderField("
      @name.inspect(io)
      io << ": "
      sensitive? ? (io << "[sensitive]") : @value.inspect(io)
      io << ')'
    end

    # :ditto:
    def to_s(io : IO) : Nil
      inspect(io)
    end

    protected def self.valid_name?(name : String) : Bool
      bytes = name.to_slice
      bytes += 1 if name.starts_with?(':')
      return false if bytes.empty?
      allowed = NAME_BYTES
      bytes.all? { |byte| allowed.unsafe_fetch(byte) }
    end

    protected def self.valid_value?(value : String) : Bool
      bytes = value.to_slice
      return true if bytes.empty?
      return false if blank?(bytes.unsafe_fetch(0)) || blank?(bytes.unsafe_fetch(bytes.size - 1))
      bytes.none? { |byte| byte < 0x20 && byte.in?(0x00, 0x0a, 0x0d) }
    end

    private def self.blank?(byte : UInt8) : Bool
      byte == 0x20 || byte == 0x09
    end
  end
end
