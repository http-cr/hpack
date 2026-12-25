# The Crystal side of tools/differential.py, which starts it. Reads or writes one
# connection event per line:
#
#     N                     a new connection
#     L <size>              the decoder's table size limit changes
#     B <hex block> <fields> a header block
#
# Fields are comma-separated `<hex name>:<hex value>:<sensitive as 0 or 1>`, or `-`
# for none.
require "./support/random_headers"

private TABLE_SIZES = [0, 31, 64, 300, 4096, 70_000]

private def format(fields : Array(Hpack::HeaderField)) : String
  return "-" if fields.empty?
  fields.join(',') { |field| "#{field.name.to_slice.hexstring}:#{field.value.to_slice.hexstring}:#{field.sensitive? ? 1 : 0}" }
end

# Writes blocks produced by the encoder.
private def generate(connections : Int32, seed : UInt64) : Nil
  headers = RandomHeaders.new(Random.new(seed))
  random = headers.random
  connections.times do
    puts "N"
    encoder = Hpack::Encoder.new(max_table_size: TABLE_SIZES.sample(random), huffman: random.next_bool)
    20.times do
      random.rand(3).times do
        size = random.next_bool ? TABLE_SIZES.sample(random) : random.rand(70_000)
        encoder.peer_max_table_size = size
        puts "L #{size}"
      end
      fields = headers.fields
      block = encoder.encode(fields)
      expected = fields.map do |field|
        Hpack::HeaderField.new(field.name, field.value, field.sensitive? || encoder.sensitive_headers.includes?(field.name))
      end
      puts "B #{block.hexstring}. #{format(expected)}"
    end
  end
end

# Replaces the fields of every block read from the standard input with those that
# the decoder returns, or with `!` and the message if it raises.
private def decode : Nil
  decoder = Hpack::Decoder.new
  STDIN.each_line do |line|
    parts = line.split(' ')
    case parts[0]
    when "N"
      decoder = Hpack::Decoder.new(max_header_list_size: nil, validate: false)
    when "L"
      decoder.max_table_size = parts[1].to_i64
    when "B"
      begin
        puts format(decoder.decode(parts[1].rchop('.').hexbytes))
      rescue ex : Hpack::DecodingError
        puts "!#{ex.message}"
      end
    else
      abort "Unknown event: #{line}"
    end
  end
end

case ARGV[0]?
when "generate" then generate(ARGV[1].to_i, ARGV[2].to_u64)
when "decode"   then decode
else                 abort "Usage: differential generate CONNECTIONS SEED | differential decode"
end
