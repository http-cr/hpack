# A minimal cleartext HTTP/2 server for tools/h2c_interop.sh. It answers every
# request with the header fields it received, and changes its table size setting
# after every request so that both peers have to resize.
#
#     h2c_server PORT
require "socket"
require "../src/hpack"

private PREFACE     = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
private TABLE_SIZES = [100, 0, 4096, 65_536, 1000]
private MAX_FRAME   = 16_384

private enum Type : UInt8
  Data         = 0
  Headers      = 1
  Priority     = 2
  RstStream    = 3
  Settings     = 4
  Ping         = 6
  GoAway       = 7
  WindowUpdate = 8
  Continuation = 9
end

private ACK         = 0x01_u8
private END_STREAM  = 0x01_u8
private END_HEADERS = 0x04_u8
private PADDED      = 0x08_u8
private PRIORITY    = 0x20_u8

private HEADER_TABLE_SIZE = 1_u16

private class Connection
  @encoder = Hpack::Encoder.new(max_table_size: 65_536)
  @decoder = Hpack::Decoder.new
  # Table sizes sent to the client and not yet acknowledged.
  @announced = Deque(Int32?).new
  @requests = 0

  def initialize(@io : TCPSocket)
  end

  def run : Nil
    preface = @io.read_string(PREFACE.bytesize)
    raise "Bad connection preface: #{preface.inspect}" if preface != PREFACE
    write(Type::Settings)
    @announced << nil
    @io.flush
    while length = @io.read_byte
      size = length.to_i << 16 | @io.read_bytes(UInt16, IO::ByteFormat::BigEndian)
      type = Type.new(@io.read_byte || raise IO::EOFError.new)
      flags = @io.read_byte || raise IO::EOFError.new
      stream = @io.read_bytes(Int32, IO::ByteFormat::BigEndian) & Int32::MAX
      payload = Bytes.new(size)
      @io.read_fully(payload)
      return if type.go_away?
      receive(type, flags, stream, payload)
      @io.flush
    end
  end

  private def receive(type : Type, flags : UInt8, stream : Int32, payload : Bytes) : Nil
    case type
    when .settings?
      if flags & ACK != 0
        @announced.shift.try { |size| @decoder.max_table_size = size }
      else
        until payload.empty?
          setting = payload[0, 6]
          payload += 6
          next if IO::ByteFormat::BigEndian.decode(UInt16, setting) != HEADER_TABLE_SIZE
          @encoder.peer_max_table_size = IO::ByteFormat::BigEndian.decode(UInt32, setting + 2)
        end
        write(Type::Settings, ACK)
      end
    when .ping?
      write(Type::Ping, ACK, 0, payload) if flags & ACK == 0
    when .headers?
      raise "CONTINUATION is not supported" if flags & END_HEADERS == 0
      respond(stream, header_block(flags, payload))
    end
  end

  private def header_block(flags : UInt8, payload : Bytes) : Bytes
    if flags & PADDED != 0
      payload = payload[1, payload.size - 1 - payload[0]]
    end
    flags & PRIORITY != 0 ? payload + 5 : payload
  end

  private def respond(stream : Int32, block : Bytes) : Nil
    fields = @decoder.decode(block)
    body = fields.map { |field| "#{field.name}: #{field.value}\n" }.sort!.join
    @requests += 1

    headers = HTTP::Headers{
      "Content-Length" => body.bytesize.to_s,
      "X-Request"      => @requests.to_s,
      "X-Repeated"     => "the same in every response",
      "Set-Cookie"     => ["a=1", "b=2"],
    }
    write(Type::Headers, END_HEADERS, stream, @encoder.encode({":status" => "200"}, headers))
    raise "Response is too large" if body.bytesize > MAX_FRAME
    write(Type::Data, END_STREAM, stream, body.to_slice)
    announce(TABLE_SIZES[@requests % TABLE_SIZES.size])
  end

  private def announce(table_size : Int32) : Nil
    setting = Bytes.new(6)
    IO::ByteFormat::BigEndian.encode(HEADER_TABLE_SIZE, setting)
    IO::ByteFormat::BigEndian.encode(table_size, setting + 2)
    write(Type::Settings, 0_u8, 0, setting)
    @announced << table_size
  end

  private def write(type : Type, flags : UInt8 = 0_u8, stream : Int32 = 0, payload : Bytes = Bytes.empty) : Nil
    @io.write_byte((payload.size >> 16).to_u8)
    @io.write_bytes(payload.size.to_u16!, IO::ByteFormat::BigEndian)
    @io.write_byte(type.value)
    @io.write_byte(flags)
    @io.write_bytes(stream, IO::ByteFormat::BigEndian)
    @io.write(payload)
  end
end

server = TCPServer.new("127.0.0.1", ARGV[0].to_i)
puts "Listening on #{server.local_address}"
STDOUT.flush
while client = server.accept?
  spawn do
    client.sync = false
    Connection.new(client).run
  rescue ex : Hpack::Error
    abort "#{ex.class}: #{ex.message}"
  rescue ex : IO::Error
    # The client closed the connection.
  ensure
    client.close
  end
end
