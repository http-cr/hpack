require "../spec_helper"

private def decode(decoder, hex : String)
  tuples(decoder.decode(hex.hexbytes))
end

describe Hpack::Decoder do
  it "starts with the HTTP/2 defaults" do
    decoder = Hpack::Decoder.new
    decoder.max_table_size.should eq(4096)
    decoder.dynamic_table_capacity.should eq(4096)
    decoder.dynamic_table_size.should eq(0)
    decoder.max_header_list_size.should eq(65_536)
    decoder.validate?.should be_true
  end

  it "returns no fields for an empty block" do
    Hpack::Decoder.new.decode(Bytes.empty).should be_empty
  end

  it "preserves order and duplicates, such as split cookies" do
    block = "0f1103613d310f1103623d320f1103613d31".hexbytes # cookie without indexing
    tuples(Hpack::Decoder.new.decode(block)).should eq([{"cookie", "a=1"}, {"cookie", "b=2"}, {"cookie", "a=1"}])
  end

  it "copies strings out of the block" do
    decoder = Hpack::Decoder.new
    block = indexed_literal("x", "1")
    fields = decoder.decode(block)
    block.fill(0)
    tuples(fields).should eq([{"x", "1"}])
    decode(decoder, "be").should eq([{"x", "1"}])
  end

  describe "literals" do
    it "indexes only literals with incremental indexing" do
      {0x40 => 34, 0x00 => 0, 0x10 => 0}.each do |first_byte, size|
        decoder = Hpack::Decoder.new
        tuples(decoder.decode(Bytes[first_byte, 1, 'x'.ord, 1, '1'.ord])).should eq([{"x", "1"}])
        decoder.dynamic_table_size.should eq(size)
      end
    end

    it "takes names from the static and dynamic tables" do
      decoder = Hpack::Decoder.new
      decode(decoder, "410161").should eq([{":authority", "a"}])
      decode(decoder, "7e0162").should eq([{":authority", "b"}])
      decode(decoder, "0f300163").should eq([{":authority", "c"}])
      decode(decoder, "1f2f0164").should eq([{":authority", "d"}])
    end

    it "reports never-indexed literals as sensitive" do
      decoder = Hpack::Decoder.new
      decoder.decode("100870617373776f726406736563726574".hexbytes)
        .should eq([field("password", "secret", sensitive: true)])
      decoder.decode("0001780131".hexbytes).should eq([field("x", "1", sensitive: false)])
      decoder.decode("1f080131".hexbytes).should eq([field("authorization", "1", sensitive: true)])
    end

    it "can take the name from an entry that the new field evicts" do
      decoder = Hpack::Decoder.new
      decoder.max_table_size = 40
      decoder.decode(Bytes[0x3f, 0x09] + indexed_literal("name", "1"))
      decode(decoder, "7e023232").should eq([{"name", "22"}])
      decode(decoder, "be").should eq([{"name", "22"}])
      decoder.dynamic_table_size.should eq(38)
    end

    it "empties the table when a field does not fit" do
      decoder = Hpack::Decoder.new
      decoder.decode(indexed_literal("x", "1"))
      decoder.decode(Bytes[0x3f, 0x09]) # 40 bytes
      decoder.dynamic_table_size.should eq(34)
      tuples(decoder.decode(indexed_literal("y", "x" * 8))).should eq([{"y", "x" * 8}])
      decoder.dynamic_table_size.should eq(0)
      expect_raises(Hpack::DecodingError, "Invalid index: 62 (highest is 61)") { decode(decoder, "be") }
    end
  end

  describe "integers and strings" do
    it "accepts 5 continuation bytes, up to UInt32::MAX" do
      decoder = Hpack::Decoder.new
      decoder.max_table_size = UInt32::MAX
      decoder.decode("3fe0ffffff0f".hexbytes)
      decoder.dynamic_table_capacity.should eq(UInt32::MAX)
      decoder.decode("3fe180808000".hexbytes)
      decoder.dynamic_table_capacity.should eq(128)
    end

    it "rejects larger integers" do
      ["3fe1ffffff0f", "3fffffffff7f", "ffffffffff7f"].each do |hex|
        expect_raises(Hpack::DecodingError, "Integer is too large") { Hpack::Decoder.new.decode(hex.hexbytes) }
      end
      expect_raises(Hpack::DecodingError, "Integer has more than 5 continuation bytes") do
        Hpack::Decoder.new.decode("ff808080808000".hexbytes)
      end
    end

    it "rejects every truncation of a block" do
      block = "82408825a849e95ba97d7f8925a849e95bb8e8b4bf".hexbytes
      Hpack::Decoder.new.decode(block).size.should eq(2)
      (2...block.size).each do |size|
        expect_raises(Hpack::DecodingError, /\A(Unexpected end of header block|Truncated string)/) do
          Hpack::Decoder.new.decode(block[0, size])
        end
      end
      expect_raises(Hpack::DecodingError, "Unexpected end of header block") { Hpack::Decoder.new.decode("ff80".hexbytes) }
    end

    it "rejects string lengths beyond Int32 without overflow" do
      expect_raises(Hpack::DecodingError, "Truncated string: expected 4294967295 bytes, got 0") do
        Hpack::Decoder.new.decode("417f80ffffff0f".hexbytes)
      end
    end

    it "rejects invalid Huffman data" do
      expect_raises(Hpack::HuffmanError) { Hpack::Decoder.new.decode("4181ff".hexbytes) }
    end
  end

  describe "indexes" do
    it "rejects index 0" do
      expect_raises(Hpack::DecodingError, "Invalid index: 0") { Hpack::Decoder.new.decode(Bytes[0x80]) }
    end

    it "accepts the last entry and rejects the one after it" do
      decode(Hpack::Decoder.new, "bd").should eq([{"www-authenticate", ""}])
      expect_raises(Hpack::DecodingError, "Invalid index: 62 (highest is 61)") { Hpack::Decoder.new.decode(Bytes[0xbe]) }

      decoder = Hpack::Decoder.new
      decoder.decode(indexed_literal("x", "1"))
      decode(decoder, "be").should eq([{"x", "1"}])
      expect_raises(Hpack::DecodingError, "Invalid index: 63 (highest is 62)") { decoder.decode(Bytes[0xbf]) }
    end

    it "applies the same bounds to name indexes" do
      expect_raises(Hpack::DecodingError, "Invalid index: 62 (highest is 61)") { Hpack::Decoder.new.decode("7e0131".hexbytes) }
    end
  end

  it "refuses to continue after a compression error" do
    decoder = Hpack::Decoder.new
    expect_raises(Hpack::DecodingError) { decoder.decode(Bytes[0x80]) }
    expect_raises(Hpack::DecodingError, "Decoder is unusable after an earlier error") { decoder.decode(Bytes[0x82]) }
  end

  describe "table size updates" do
    it "applies updates at the start of a block" do
      decoder = Hpack::Decoder.new
      decoder.decode(indexed_literal("x", "1"))
      decode(decoder, "203fe11f82").should eq([{":method", "GET"}])
      decoder.dynamic_table_size.should eq(0)
      decoder.dynamic_table_capacity.should eq(4096)
    end

    it "evicts entries when shrinking" do
      decoder = Hpack::Decoder.new
      decoder.decode(indexed_literal("x", "1") + indexed_literal("y", "2"))
      decoder.decode("3f03".hexbytes) # 34 bytes
      decoder.dynamic_table_size.should eq(34)
      decode(decoder, "be").should eq([{"y", "2"}])
    end

    it "rejects updates after a field" do
      expect_raises(Hpack::DecodingError, "Table size update after a header field") { Hpack::Decoder.new.decode("8220".hexbytes) }
    end

    it "rejects more than two updates" do
      Hpack::Decoder.new.decode("2020".hexbytes).should be_empty
      expect_raises(Hpack::DecodingError, "More than 2 table size updates") { Hpack::Decoder.new.decode("202020".hexbytes) }
    end

    it "rejects updates above the limit" do
      Hpack::Decoder.new.decode("3fe11f".hexbytes).should be_empty
      expect_raises(Hpack::DecodingError, "Table size update to 4097 exceeds the limit of 4096") do
        Hpack::Decoder.new.decode("3fe21f".hexbytes)
      end
    end
  end

  describe "#max_table_size=" do
    it "permits a larger table without enlarging it" do
      decoder = Hpack::Decoder.new
      decoder.max_table_size = 8192
      decoder.max_table_size.should eq(8192)
      decoder.dynamic_table_capacity.should eq(4096)
      decode(decoder, "82").should eq([{":method", "GET"}])
      decoder.decode("3fe13f".hexbytes)
      decoder.dynamic_table_capacity.should eq(8192)
    end

    it "evicts at once and requires an update after a reduction" do
      decoder = Hpack::Decoder.new
      decoder.decode(indexed_literal("x", "1"))
      decoder.max_table_size = 33
      decoder.dynamic_table_size.should eq(0)
      decoder.dynamic_table_capacity.should eq(33)
      decode(decoder, "3f0282").should eq([{":method", "GET"}])
      decode(decoder, "82").should eq([{":method", "GET"}])
    end

    it "rejects a block without the required update" do
      ["82", ""].each do |hex|
        decoder = Hpack::Decoder.new
        decoder.max_table_size = 4095
        expect_raises(Hpack::DecodingError, "Missing table size update after the limit was reduced") do
          decoder.decode(hex.hexbytes)
        end
      end
    end

    it "requires the lowest of several limits to be acknowledged" do
      decoder = Hpack::Decoder.new
      decoder.max_table_size = 0
      decoder.max_table_size = 4096
      decode(decoder, "203fe11f82").should eq([{":method", "GET"}])

      decoder = Hpack::Decoder.new
      decoder.max_table_size = 0
      decoder.max_table_size = 4096
      expect_raises(Hpack::DecodingError, "Table size update to 4096 exceeds the limit of 0") do
        decoder.decode("3fe11f82".hexbytes)
      end
    end

    it "requires no update if the peer already uses a smaller table" do
      decoder = Hpack::Decoder.new
      decoder.decode(Bytes[0x20])
      decoder.max_table_size = 100
      decode(decoder, "82").should eq([{":method", "GET"}])
    end

    it "accepts the whole range of the setting and nothing else" do
      decoder = Hpack::Decoder.new
      decoder.max_table_size = 4_294_967_295_u32
      decoder.max_table_size.should eq(4_294_967_295)
      expect_raises(ArgumentError, "Table size must be in 0..4294967295, got -1") { decoder.max_table_size = -1 }
      expect_raises(ArgumentError) { decoder.max_table_size = 4_294_967_296 }
    end
  end

  describe "invalid fields" do
    it "processes the whole block before raising, and stays usable" do
      decoder = Hpack::Decoder.new
      block = indexed_literal("X", "1") + indexed_literal("y", "2")
      expect_raises(Hpack::MalformedHeaderError, %(Invalid header name: "X")) { decoder.decode(block) }
      decoder.dynamic_table_size.should eq(68)
      decode(decoder, "be").should eq([{"y", "2"}])
    end

    it "rejects invalid fields again when they come from the table" do
      decoder = Hpack::Decoder.new
      expect_raises(Hpack::MalformedHeaderError) { decoder.decode(indexed_literal("x", "a\r\nb")) }
      expect_raises(Hpack::MalformedHeaderError, %(Invalid value for header "x")) { decoder.decode(Bytes[0xbe]) }
      decode(decoder, "7e0131").should eq([{"x", "1"}])
    end

    it "reuses cached name validity when referencing a table name" do
      decoder = Hpack::Decoder.new
      expect_raises(Hpack::MalformedHeaderError, %(Invalid header name: "Bad-Name")) do
        decoder.decode(indexed_literal("Bad-Name", "1"))
      end
      expect_raises(Hpack::MalformedHeaderError, %(Invalid header name: "Bad-Name")) do
        decoder.decode("7e0132".hexbytes)
      end
      invalid_fields = Hpack::Decoder.new(validate: false)
      invalid_fields.decode(indexed_literal("Bad-Name", "1"))
      ref_fields = invalid_fields.decode("7e0132".hexbytes)
      ref_fields[0].valid?.should be_false

      # Large referenced name repeated many times must stay fast (no O(N*M) rescanning).
      fast = Hpack::Decoder.new(max_header_list_size: 65_536)
      fast.decode(Hpack::Encoder.new.encode([{"a" * 4000, "v"}]))
      repeated = Bytes.new(16_384) { |i| i.even? ? 0x7e_u8 : 0x00_u8 }
      elapsed = Time.measure do
        expect_raises(Hpack::HeaderListTooLargeError) { fast.decode(repeated) }
      end
      elapsed.should be < 50.milliseconds
    end

    it "does not hide a compression error later in the block" do
      expect_raises(Hpack::DecodingError, "Invalid index: 0") do
        Hpack::Decoder.new.decode(indexed_literal("X", "1") + Bytes[0x80])
      end
    end

    it "is not a compression error" do
      (Hpack::MalformedHeaderError.new.is_a?(Hpack::DecodingError)).should be_false
      (Hpack::HeaderListTooLargeError.new.is_a?(Hpack::DecodingError)).should be_false
    end

    it "returns them without validation" do
      fields = Hpack::Decoder.new(validate: false).decode(indexed_literal("X", "a\nb"))
      tuples(fields).should eq([{"X", "a\nb"}])
      fields[0].valid?.should be_false
    end
  end

  describe "#max_header_list_size" do
    it "rejects negative and out-of-range limits" do
      expect_raises(ArgumentError, "non-negative") { Hpack::Decoder.new(max_header_list_size: -1) }
      expect_raises(ArgumentError, "exceeds") { Hpack::Decoder.new(max_header_list_size: UInt64::MAX) }
      decoder = Hpack::Decoder.new
      expect_raises(ArgumentError, "non-negative") { decoder.max_header_list_size = -1 }
      expect_raises(ArgumentError, "exceeds") { decoder.max_header_list_size = UInt64::MAX }
      decoder.max_header_list_size.should eq(65_536)
    end

    it "accepts lists up to the limit" do
      decoder = Hpack::Decoder.new(max_header_list_size: 68)
      tuples(decoder.decode(indexed_literal("x", "1") + indexed_literal("y", "2"))).size.should eq(2)
    end

    it "raises above the limit, but keeps the table in sync" do
      decoder = Hpack::Decoder.new(max_header_list_size: 67)
      expect_raises(Hpack::HeaderListTooLargeError, "Header list is larger than 67 bytes") do
        decoder.decode(indexed_literal("x", "1") + indexed_literal("y", "2"))
      end
      decoder.dynamic_table_size.should eq(68)
      decode(decoder, "be").should eq([{"y", "2"}])
    end

    it "stops amplification through repeated references by default" do
      decoder = Hpack::Decoder.new
      value = "v" * 4000
      decoder.decode(Bytes[0x40, 1, 'x'.ord, 0x7f, 0xa1, 0x1e] + value.to_slice)
      expect_raises(Hpack::HeaderListTooLargeError) { decoder.decode(Bytes.new(16_384, 0xbe_u8)) }

      decoder.max_header_list_size = nil
      decoder.decode(Bytes.new(16_384, 0xbe_u8)).size.should eq(16_384)
    end
  end
end
