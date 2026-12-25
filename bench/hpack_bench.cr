# crystal run --release bench/hpack_bench.cr
require "benchmark"
require "../src/hpack"

REQUEST = [
  {":method", "GET"},
  {":scheme", "https"},
  {":authority", "www.example.com"},
  {":path", "/api/v1/users/12345/profile?include=roles,permissions"},
  {"user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"},
  {"accept", "application/json, text/plain, */*"},
  {"accept-encoding", "gzip, deflate, br"},
  {"accept-language", "en-US,en;q=0.9"},
  {"cache-control", "no-cache"},
  {"x-request-id", "550e8400-e29b-41d4-a716-446655440000"},
]

encoder = Hpack::Encoder.new
decoder = Hpack::Decoder.new
cold_block = encoder.encode(REQUEST)
decoder.decode(cold_block)
warm_block = encoder.encode(REQUEST)

text = "https://www.example.com/api/v1/users/12345/profile?include=roles,permissions" * 20
encoded_text = Hpack::Huffman.encode(text)

full_tables = [4096, 65_536, 1_048_576].map do |size|
  full = Hpack::Encoder.new(max_table_size: size)
  full.peer_max_table_size = size
  (size // 40).times { |i| full.encode([{"x-id", i.to_s}]) }
  {size, full}
end
counter = 0

Benchmark.ips do |x|
  x.report("Huffman.encode, #{text.bytesize} bytes") { Hpack::Huffman.encode(text) }
  x.report("Huffman.decode, #{encoded_text.size} bytes") { Hpack::Huffman.decode(encoded_text) }
  x.report("encode 10 known fields") { encoder.encode(REQUEST) }
  x.report("decode 10 known fields") { decoder.decode(warm_block) }
  x.report("encode 10 new fields") { Hpack::Encoder.new.encode(REQUEST) }
  x.report("decode 10 new fields") { Hpack::Decoder.new.decode(cold_block) }
  full_tables.each do |(size, full)|
    x.report("encode a new field, full table of #{size}") { full.encode([{"x-id", (counter &+= 1).to_s}]) }
  end
end
