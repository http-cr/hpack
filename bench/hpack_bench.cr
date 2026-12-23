require "benchmark"
require "../src/hpack"

sample_headers = [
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

huff_sample = "https://www.example.com/api/v1/users/12345/profile?include=roles,permissions"
huff_encoded = Hpack::Huffman.encode(huff_sample)

enc_warm = Hpack::Encoder.new
dec_warm = Hpack::Decoder.new
encoded_block = enc_warm.encode(sample_headers)
dec_warm.decode_list(encoded_block)
encoded_warm = enc_warm.encode(sample_headers)
dec_warm.decode_list(encoded_warm)

puts "=== HPACK Benchmarks (Crystal --release) ==="
Benchmark.ips do |x|
  x.report("Huffman.encode (#{huff_sample.bytesize}B)") do
    Hpack::Huffman.encode(huff_sample)
  end

  x.report("Huffman.decode (#{huff_encoded.size}B)") do
    Hpack::Huffman.decode(huff_encoded)
  end

  x.report("Encoder#encode (warm dynamic table, 10 headers)") do
    enc_warm.encode(sample_headers)
  end

  x.report("Decoder#decode_list (warm dynamic table, 10 headers)") do
    dec_warm.decode_list(encoded_warm)
  end

  x.report("Encoder#encode (cold, 10 headers)") do
    Hpack::Encoder.new.encode(sample_headers)
  end

  x.report("Decoder#decode_list (cold, 10 headers)") do
    Hpack::Decoder.new.decode_list(encoded_block)
  end
end
