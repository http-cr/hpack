require "./spec_helper"

# The sequences of RFC 7541 Appendix C.3 to C.6: hex block, fields, and table size
# after each block.
private REQUESTS = [
  [{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}],
  [{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}, {"cache-control", "no-cache"}],
  [{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"}, {":authority", "www.example.com"}, {"custom-key", "custom-value"}],
]
private REQUEST_TABLE_SIZES = [57, 110, 164]

private RESPONSES = [
  [{":status", "302"}, {"cache-control", "private"}, {"date", "Mon, 21 Oct 2013 20:13:21 GMT"}, {"location", "https://www.example.com"}],
  [{":status", "307"}, {"cache-control", "private"}, {"date", "Mon, 21 Oct 2013 20:13:21 GMT"}, {"location", "https://www.example.com"}],
  [{":status", "200"}, {"cache-control", "private"}, {"date", "Mon, 21 Oct 2013 20:13:22 GMT"}, {"location", "https://www.example.com"}, {"content-encoding", "gzip"}, {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"}],
]
private RESPONSE_TABLE_SIZES = [222, 222, 215]

private C3 = %w(
  828684410f7777772e6578616d706c652e636f6d
  828684be58086e6f2d6361636865
  828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565
)
private C4 = %w(
  828684418cf1e3c2e5f23a6ba0ab90f4ff
  828684be5886a8eb10649cbf
  828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf
)
private C5 = %w(
  4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d
  4803333037c1c0bf
  88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31
)
private C6 = %w(
  488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3
  4883640effc1c0bf
  88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007
)

# The response examples use a table of 256 bytes. An HTTP/2 connection reaches that
# state with a table size update, which is prepended to the first block.
private SIZE_UPDATE = "3fe101"

private def check(blocks, field_lists, table_sizes, huffman, limited)
  decoder = Hpack::Decoder.new
  encoder = Hpack::Encoder.new(huffman: huffman)
  decoder.max_table_size = encoder.peer_max_table_size = 256 if limited

  blocks.each_with_index do |block, i|
    block = SIZE_UPDATE + block if limited && i == 0
    tuples(decoder.decode(block.hexbytes)).should eq(field_lists[i])
    decoder.dynamic_table_size.should eq(table_sizes[i])
    next if field_lists[i].any? { |(name, _)| name == "set-cookie" } # never indexed by Encoder
    # The RFC uses Huffman coding for "307" too, which does not make it shorter.
    encoder.encode(field_lists[i]).hexstring.should eq(block.sub("4883640eff", "4803333037"))
    encoder.dynamic_table_size.should eq(table_sizes[i])
  end
end

describe "RFC 7541 Appendix C" do
  it "C.2 field representations" do
    [
      {"400a637573746f6d2d6b65790d637573746f6d2d686561646572", field("custom-key", "custom-header"), 55},
      {"040c2f73616d706c652f70617468", field(":path", "/sample/path"), 0},
      {"100870617373776f726406736563726574", field("password", "secret", sensitive: true), 0},
      {"82", field(":method", "GET"), 0},
    ].each do |(block, expected, table_size)|
      decoder = Hpack::Decoder.new
      decoder.decode(block.hexbytes).should eq([expected])
      decoder.dynamic_table_size.should eq(table_size)
    end
  end

  it "C.3 requests without Huffman coding" do
    check(C3, REQUESTS, REQUEST_TABLE_SIZES, huffman: false, limited: false)
  end

  it "C.4 requests with Huffman coding" do
    check(C4, REQUESTS, REQUEST_TABLE_SIZES, huffman: true, limited: false)
  end

  it "C.5 responses without Huffman coding" do
    check(C5, RESPONSES, RESPONSE_TABLE_SIZES, huffman: false, limited: true)
  end

  it "C.6 responses with Huffman coding" do
    check(C6, RESPONSES, RESPONSE_TABLE_SIZES, huffman: true, limited: true)
  end
end

describe "RFC 7541 Appendix A" do
  it "is the static table" do
    lines = File.read_lines("#{__DIR__}/fixtures/rfc7541_appendix_a.txt").reject(&.starts_with?('#'))
    lines.size.should eq(61)
    lines.each do |line|
      index, name, value = line.split('|')
      Hpack::StaticTable[index.to_i].should eq(field(name, value))
      name_index = Hpack::StaticTable.name_index(name) || fail "No index for #{name}"
      Hpack::StaticTable.exact_index(name_index, value).should eq(index.to_i)
    end
  end
end
