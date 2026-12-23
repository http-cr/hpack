require "./spec_helper"

describe "RFC 7541 Compliance & Test Vectors" do
  describe "Appendix C.1 Integer Representation" do
    it "decodes multi-byte integers accurately (e.g. 1337, 4096, 65535)" do
      decoder = Hpack::Decoder.new(max_dynamic_table_size: 100_000)
      # Dynamic table size update (5-bit prefix):
      # 4096 = 31 + 4065; 4065 = 0xE1 (97 | 0x80), 0x1F (31) -> 31 + 97 + 31*128 = 4096
      decoder.decode(Bytes[0x3f, 0xe1, 0x1f])
      decoder.max_dynamic_table_size.should eq(4096)

      # 1337 = 31 + 1306; 1306 = 0x9A (26 | 0x80), 0x0A (10) -> 31 + 26 + 10*128 = 1337
      decoder.decode(Bytes[0x3f, 0x9a, 0x0a])
      decoder.max_dynamic_table_size.should eq(1337)

      # 65535 = 31 + 65504; 65504 = 0xE0 (96 | 0x80), 0xFF (127 | 0x80), 0x03 (3)
      # 31 + 96 + 127*128 + 3*16384 = 127 + 16256 + 49152 = 65535
      decoder.decode(Bytes[0x3f, 0xe0, 0xff, 0x03])
      decoder.max_dynamic_table_size.should eq(65535)
    end
  end

  describe "Appendix C.2 Header Field Representation Examples" do
    it "C.2.1 Literal Header Field with Indexing" do
      decoder = Hpack::Decoder.new
      wire = "400a637573746f6d2d6b65790d637573746f6d2d686561646572".hexbytes
      decoder.decode_list(wire).should eq([{"custom-key", "custom-header"}])
      decoder.dynamic_table_size.should eq(55)
    end

    it "C.2.2 Literal Header Field without Indexing" do
      decoder = Hpack::Decoder.new
      wire = "040c2f73616d706c652f70617468".hexbytes
      decoder.decode_list(wire).should eq([{":path", "/sample/path"}])
      decoder.dynamic_table_size.should eq(0)
    end

    it "C.2.3 Literal Header Field Never Indexed" do
      decoder = Hpack::Decoder.new
      wire = "100870617373776f726406736563726574".hexbytes
      decoder.decode_list(wire).should eq([{"password", "secret"}])
      decoder.dynamic_table_size.should eq(0)
    end

    it "C.2.4 Indexed Header Field" do
      decoder = Hpack::Decoder.new
      wire = "82".hexbytes
      decoder.decode_list(wire).should eq([{":method", "GET"}])
    end
  end

  describe "Appendix C.3 Request Examples without Huffman Coding" do
    it "decodes C.3.1, C.3.2, and C.3.3 sequentially" do
      decoder = Hpack::Decoder.new

      # C.3.1 First Request
      w1 = "828684410f7777772e6578616d706c652e636f6d".hexbytes
      decoder.decode_list(w1).should eq([
        {":method", "GET"},
        {":scheme", "http"},
        {":path", "/"},
        {":authority", "www.example.com"},
      ])
      decoder.dynamic_table_size.should eq(57)

      # C.3.2 Second Request
      w2 = "828684be58086e6f2d6361636865".hexbytes
      decoder.decode_list(w2).should eq([
        {":method", "GET"},
        {":scheme", "http"},
        {":path", "/"},
        {":authority", "www.example.com"},
        {"cache-control", "no-cache"},
      ])
      decoder.dynamic_table_size.should eq(110)

      # C.3.3 Third Request
      w3 = "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565".hexbytes
      decoder.decode_list(w3).should eq([
        {":method", "GET"},
        {":scheme", "https"},
        {":path", "/index.html"},
        {":authority", "www.example.com"},
        {"custom-key", "custom-value"},
      ])
      decoder.dynamic_table_size.should eq(164)
    end
  end

  describe "Appendix C.4 Request Examples with Huffman Coding" do
    it "decodes C.4.1, C.4.2, and C.4.3 sequentially" do
      decoder = Hpack::Decoder.new

      w1 = "828684418cf1e3c2e5f23a6ba0ab90f4ff".hexbytes
      decoder.decode_list(w1).should eq([
        {":method", "GET"},
        {":scheme", "http"},
        {":path", "/"},
        {":authority", "www.example.com"},
      ])

      w2 = "828684be5886a8eb10649cbf".hexbytes
      decoder.decode_list(w2).should eq([
        {":method", "GET"},
        {":scheme", "http"},
        {":path", "/"},
        {":authority", "www.example.com"},
        {"cache-control", "no-cache"},
      ])

      w3 = "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf".hexbytes
      decoder.decode_list(w3).should eq([
        {":method", "GET"},
        {":scheme", "https"},
        {":path", "/index.html"},
        {":authority", "www.example.com"},
        {"custom-key", "custom-value"},
      ])
    end
  end

  describe "Appendix C.5 Response Examples without Huffman Coding (256-byte table)" do
    it "decodes C.5.1, C.5.2, and C.5.3 with eviction" do
      decoder = Hpack::Decoder.new(max_dynamic_table_size: 256)

      w1 = "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d".hexbytes
      decoder.decode_list(w1).should eq([
        {":status", "302"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"},
      ])
      decoder.dynamic_table_size.should eq(222)

      w2 = "4803333037c1c0bf".hexbytes
      decoder.decode_list(w2).should eq([
        {":status", "307"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"},
      ])
      decoder.dynamic_table_size.should eq(222)

      w3 = "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31".hexbytes
      decoder.decode_list(w3).should eq([
        {":status", "200"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
        {"location", "https://www.example.com"},
        {"content-encoding", "gzip"},
        {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
      ])
      decoder.dynamic_table_size.should eq(215)
    end
  end

  describe "Appendix C.6 Response Examples with Huffman Coding (256-byte table)" do
    it "decodes C.6.1, C.6.2, and C.6.3 with eviction" do
      decoder = Hpack::Decoder.new(max_dynamic_table_size: 256)

      w1 = "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3".hexbytes
      decoder.decode_list(w1).should eq([
        {":status", "302"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"},
      ])

      w2 = "4883640effc1c0bf".hexbytes
      decoder.decode_list(w2).should eq([
        {":status", "307"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
        {"location", "https://www.example.com"},
      ])

      w3 = "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007".hexbytes
      decoder.decode_list(w3).should eq([
        {":status", "200"},
        {"cache-control", "private"},
        {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
        {"location", "https://www.example.com"},
        {"content-encoding", "gzip"},
        {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
      ])
    end
  end

  describe "Duplicate headers preservation" do
    it "round-trips multiple set-cookie headers via encode/decode_list" do
      encoder = Hpack::Encoder.new
      decoder = Hpack::Decoder.new
      headers = [
        {":status", "200"},
        {"set-cookie", "a=1"},
        {"set-cookie", "b=2"},
        {"set-cookie", "c=3"},
      ]
      encoded = encoder.encode(headers)
      decoder.decode_list(encoded).should eq(headers)
    end
  end

  describe "RFC 7541 Section 4.2 & 5.2 strict error checks" do
    it "rejects dynamic table size update after header fields" do
      decoder = Hpack::Decoder.new
      expect_raises(Hpack::DecodingError, /beginning/) do
        decoder.decode(Bytes[0x82, 0x20])
      end
    end

    it "rejects dynamic table size update exceeding protocol max" do
      decoder = Hpack::Decoder.new(max_dynamic_table_size: 256)
      expect_raises(Hpack::DecodingError, /exceeds maximum/) do
        # Size update to 4096 > 256
        decoder.decode(Bytes[0x3f, 0xe1, 0x1f])
      end
    end

    it "rejects truncated string literal" do
      decoder = Hpack::Decoder.new
      expect_raises(Hpack::DecodingError) do
        # Literal with indexing, index 1 (:authority), length 10, only 2 bytes follow
        decoder.decode(Bytes[0x41, 0x0a, 'a'.ord, 'b'.ord])
      end
    end

    it "rejects Huffman padding longer than 7 bits" do
      expect_raises(Hpack::HuffmanError, /7 bits/) do
        Hpack::Huffman.decode(Bytes[0xff])
      end
      expect_raises(Hpack::HuffmanError, /7 bits/) do
        Hpack::Huffman.decode(Bytes[0xff, 0xff])
      end
    end

    it "rejects Huffman EOS symbol in data" do
      expect_raises(Hpack::HuffmanError, /EOS/) do
        Hpack::Huffman.decode(Bytes[0xff, 0xff, 0xff, 0xfc])
      end
    end

    it "rejects non-1 Huffman padding bits" do
      # 'a' = 0b00011 (5 bits). Valid padding = 0b111 -> 0x1F. Invalid padding = 0b110 -> 0x1E.
      Hpack::Huffman.decode(Bytes[0x1f]).should eq("a")
      expect_raises(Hpack::HuffmanError, /MSB of EOS/) do
        Hpack::Huffman.decode(Bytes[0x1e])
      end
    end
  end
end
