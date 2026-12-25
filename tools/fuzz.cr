# Fuzzes the encoder and decoder with random and hostile input.
#
#     crystal run --release tools/fuzz.cr -- [SECONDS [SEED]]
#
# Runs for SECONDS (default 10) per mode. Iteration N only depends on SEED and N,
# and a failure prints both.
require "./support/random_headers"

private TABLE_SIZES     = [0, 31, 33, 34, 64, 100, 300, 4096, 20_000, 70_000]
private EXPECTED_ERRORS = {Hpack::DecodingError, Hpack::MalformedHeaderError, Hpack::HeaderListTooLargeError}

private def fuzz(mode : String, seconds : Float64, seed : UInt64, & : Random -> Int32) : Nil
  deadline = Time.instant + seconds.seconds
  iteration = 0_u64
  checks = 0_i64
  while Time.instant < deadline
    iteration += 1
    begin
      checks += yield Random.new(seed &* 1_000_003 &+ iteration)
    rescue ex
      abort "#{mode} failed: seed=#{seed} iteration=#{iteration}\n#{ex.inspect_with_backtrace}"
    end
  end
  abort "#{mode} checked nothing" if checks == 0
  puts "#{mode}: #{checks} blocks in #{iteration} connections"
end

# Everything encoded must decode to the same fields and leave the same tables.
private def round_trip(random : Random) : Int32
  headers = RandomHeaders.new(random)
  encoder = Hpack::Encoder.new(max_table_size: TABLE_SIZES.sample(random), huffman: random.next_bool, sensitive_headers: ["X-N3"])
  decoder = Hpack::Decoder.new(max_header_list_size: nil)
  50.times do
    random.rand(4).times do
      size = random.next_bool ? TABLE_SIZES.sample(random) : random.rand(70_000)
      encoder.peer_max_table_size = size
      decoder.max_table_size = size
    end
    fields = headers.fields
    decoded = decoder.decode(encoder.encode(fields))
    raise "Fields differ:\n#{fields}\n#{decoded}" if decoded.map(&.to_tuple) != fields.map(&.to_tuple)
    fields.zip(decoded) do |field, result|
      raise "Lost the sensitive marking of #{field}" if field.sensitive? && !result.sensitive?
    end
    TableCheck.verify(encoder, decoder)
  end
  50
end

# Damaged and random blocks must only raise the documented errors.
private def hostile(random : Random) : Int32
  headers = RandomHeaders.new(random)
  encoder = Hpack::Encoder.new
  decoder = Hpack::Decoder.new
  20.times do |i|
    block = random.rand(3) == 0 ? random.random_bytes(random.rand(64)) : damage(encoder.encode(headers.fields), random)
    begin
      decoder.decode(block)
    rescue ex : Hpack::Error
      raise ex unless ex.class.in?(EXPECTED_ERRORS) || ex.is_a?(Hpack::HuffmanError)
      return i + 1 if ex.is_a?(Hpack::DecodingError)
    end
    TableCheck.verify(decoder)
  end
  20
end

private def damage(block : Bytes, random : Random) : Bytes
  return block if block.empty? || random.next_bool
  random.rand(1..3).times { block[random.rand(block.size)] = [0xff_u8, 0x80_u8, 0x7f_u8, random.rand(256).to_u8].sample(random) }
  random.rand(3) == 0 ? block[0, random.rand(block.size + 1)] : block
end

seconds = (ARGV[0]? || "10").to_f
seed = (ARGV[1]? || "1").to_u64
fuzz("round-trip", seconds, seed) { |random| round_trip(random) }
fuzz("hostile", seconds, seed) { |random| hostile(random) }
