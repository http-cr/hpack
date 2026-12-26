require "../spec_helper"

private def hex(encoder, fields)
  encoder.encode(fields).hexstring
end

private def plain(**options)
  Hpack::Encoder.new(**options, huffman: false)
end

describe Hpack::Encoder do
  it "starts with the HTTP/2 defaults" do
    encoder = Hpack::Encoder.new
    encoder.max_table_size.should eq(4096)
    encoder.peer_max_table_size.should eq(4096)
    encoder.dynamic_table_capacity.should eq(4096)
    encoder.dynamic_table_size.should eq(0)
    encoder.huffman?.should be_true
  end

  it "encodes nothing for no fields" do
    Hpack::Encoder.new.encode([] of {String, String}).should be_empty
  end

  it "uses the index of every static entry" do
    encoder = Hpack::Encoder.new(sensitive_headers: [] of String)
    (1..61).each do |index|
      entry = Hpack::StaticTable[index]
      next if encoder.sensitive_headers.includes?(entry.name)
      encoder.encode([entry]).should eq(Bytes[0x80 | index])
    end
    encoder.dynamic_table_size.should eq(0)
  end

  it "refers to dynamic entries by index, newest first" do
    encoder = plain
    hex(encoder, [{"x", "1"}]).should eq("4001780131")
    hex(encoder, [{"y", "2"}]).should eq("4001790132")
    hex(encoder, [{"x", "1"}, {"y", "2"}]).should eq("bfbe")
  end

  it "refers to names in the static and dynamic tables" do
    encoder = plain
    hex(encoder, [{":path", "/a"}]).should eq("44022f61")
    hex(encoder, [{"x", "1"}]).should eq("4001780131")
    hex(encoder, [{"x", "2"}]).should eq("7e0132")
  end

  it "encodes large integers with continuation bytes" do
    encoder = plain
    hex(encoder, [{":path", "a" * 126}])[0, 6].should eq("447e61")
    hex(encoder, [{":path", "a" * 127}])[0, 6].should eq("447f00")
    hex(encoder, [{":path", "a" * 254}])[0, 6].should eq("447f7f")
    hex(encoder, [{":path", "a" * 255}])[0, 8].should eq("447f8001")
    encoder.peer_max_table_size = 1337
    hex(encoder, [] of {String, String}).should eq("3f9a0a")
  end

  it "uses Huffman only for strings that become shorter" do
    encoder = Hpack::Encoder.new
    hex(encoder, [{":path", "www.example.com"}]).should eq("448cf1e3c2e5f23a6ba0ab90f4ff")
    hex(encoder, [{":path", "&&"}]).should eq("44022626") # the same size
    hex(encoder, [{":path", "\\\\"}]).should eq("44025c5c")
    encoder.huffman = false
    hex(encoder, [{":path", "/aaaa"}]).should eq("44052f61616161")
  end

  describe "inputs" do
    it "accepts hashes, iterators, fields and mixtures" do
      expected = Bytes[0x82, 0x84]
      Hpack::Encoder.new.encode({":method" => "GET", ":path" => "/"}).should eq(expected)
      Hpack::Encoder.new.encode([{":method", "GET"}, {":path", "/"}].each).should eq(expected)
      Hpack::Encoder.new.encode([field(":method", "GET"), field(":path", "/")]).should eq(expected)
      Hpack::Encoder.new.encode([field(":method", "GET"), {":path", "/"}]).should eq(expected)
    end

    it "encodes HTTP::Headers in lowercase, with repeated values, after pseudo-headers" do
      headers = HTTP::Headers{"X-Tag" => ["1", "2"], "Accept" => "*/*"}
      block = Hpack::Encoder.new.encode({":method" => "GET", ":path" => "/"}, headers)
      tuples(Hpack::Decoder.new.decode(block)).should eq([
        {":method", "GET"}, {":path", "/"}, {"x-tag", "1"}, {"x-tag", "2"}, {"accept", "*/*"},
      ])
    end

    it "encodes HTTP::Headers without pseudo-headers, for trailers" do
      hex(plain, HTTP::Headers{"X" => "1"}).should eq("4001780131")
    end

    it "rejects names and values in HTTP::Headers that HTTP/2 forbids" do
      expect_raises(Hpack::MalformedHeaderError) { Hpack::Encoder.new.encode({"Bad" => "v"}, HTTP::Headers.new) }
      expect_raises(Hpack::MalformedHeaderError) { Hpack::Encoder.new.encode(HTTP::Headers{"x" => "v "}) }
    end
  end

  describe "failed calls" do
    it "leave the table in sync with the peer" do
      encoder = Hpack::Encoder.new
      decoder = Hpack::Decoder.new
      decoder.decode(encoder.encode([{"x-user", "mallory"}, {"x-user", "alice"}]))
      expect_raises(Hpack::MalformedHeaderError, %(Invalid header name: "Bad")) do
        encoder.encode([{"x-other", "zz"}, {"Bad", "v"}])
      end
      encoder.dynamic_table_size.should eq(decoder.dynamic_table_size)
      tuples(decoder.decode(encoder.encode([{"x-user", "alice"}]))).should eq([{"x-user", "alice"}])
    end

    it "keep a queued table size update" do
      encoder = Hpack::Encoder.new
      encoder.peer_max_table_size = 0
      expect_raises(Hpack::MalformedHeaderError) { encoder.encode([{"Bad", "v"}]) }
      hex(encoder, [{":method", "GET"}]).should eq("2082")
    end

    it "include lists that do not fit into Bytes" do
      encoder = Hpack::Encoder.new
      value = "v" * (1 << 20)
      fields = [field("x", value)] * 2100
      expect_raises(ArgumentError, "Header list is too large") { encoder.encode(fields) }
      encoder.dynamic_table_size.should eq(0)
    end

    it "include exceptions raised by the enumerable" do
      encoder = Hpack::Encoder.new
      fields = [1, 2].each.map { |i| i == 1 ? {"x", "1"} : raise IO::Error.new("broken") }
      expect_raises(IO::Error, "broken") { encoder.encode(fields) }
      encoder.dynamic_table_size.should eq(0)
    end
  end

  describe "table size" do
    it "announces a maximum below the protocol default" do
      encoder = plain(max_table_size: 100)
      encoder.dynamic_table_capacity.should eq(100)
      hex(encoder, [{":method", "GET"}]).should eq("3f4582")
      hex(encoder, [{":method", "GET"}]).should eq("82")
    end

    it "exceeds the protocol default only when the peer allows it" do
      encoder = plain(max_table_size: 8192)
      encoder.dynamic_table_capacity.should eq(4096)
      hex(encoder, [{":method", "GET"}]).should eq("82")
      encoder.peer_max_table_size = 6000
      encoder.dynamic_table_capacity.should eq(6000)
      encoder.peer_max_table_size = UInt32::MAX
      encoder.peer_max_table_size.should eq(UInt32::MAX)
      encoder.dynamic_table_capacity.should eq(8192)
      hex(encoder, [{":method", "GET"}]).should eq("3fd12e3fe13f82")
    end

    it "stays in sync with a default decoder when created with a large maximum" do
      encoder = Hpack::Encoder.new(max_table_size: 8192)
      decoder = Hpack::Decoder.new
      fields = (0...60).map { |i| {"h#{i}", "v" * 80} }
      tuples(decoder.decode(encoder.encode(fields))).should eq(fields)
      tuples(decoder.decode(encoder.encode(fields[0, 1]))).should eq(fields[0, 1])
    end

    it "ignores peer limits above its own maximum" do
      encoder = plain
      encoder.peer_max_table_size = 65_536
      encoder.dynamic_table_capacity.should eq(4096)
      hex(encoder, [{":method", "GET"}]).should eq("82")
    end

    it "announces the smallest intermediate size and the final one" do
      encoder = plain
      encoder.encode([{"x", "1"}])
      [100, 0, 50, 4096].each { |size| encoder.peer_max_table_size = size }
      encoder.dynamic_table_size.should eq(0)
      hex(encoder, [{"x", "1"}]).should eq("203fe11f4001780131")
      hex(encoder, [{"x", "1"}]).should eq("be")
    end

    it "evicts to exactly the new size" do
      encoder = plain
      encoder.encode([{"x", "1"}, {"y", "2"}])
      encoder.peer_max_table_size = 67
      encoder.dynamic_table_size.should eq(34)
      hex(encoder, [{"y", "2"}, {"x", "1"}]).should eq("3f24be4001780131")
    end

    it "does not index fields larger than the table" do
      encoder = plain(max_table_size: 40)
      encoder.encode([{"x", "1"}])
      hex(encoder, [{"y", "12345678"}]).should eq("000179083132333435363738")
      hex(encoder, [{":path", "/234"}]).should eq("04042f323334")
      hex(encoder, [{"x", "1"}]).should eq("be")
      hex(encoder, [{"y", "1234567"}]).should eq("4001790731323334353637")
      hex(encoder, [{"y", "1234567"}]).should eq("be")
    end

    it "accepts the whole range of the setting and nothing else" do
      Hpack::Encoder.new(max_table_size: UInt32::MAX).max_table_size.should eq(UInt32::MAX)
      expect_raises(ArgumentError) { Hpack::Encoder.new(max_table_size: -1) }
      expect_raises(ArgumentError) { Hpack::Encoder.new.peer_max_table_size = 4_294_967_296 }
    end
  end

  describe "sensitive fields" do
    it "never indexes the default names" do
      encoder = plain
      {
        "authorization"       => "1f080178",
        "cookie"              => "1f110178",
        "proxy-authorization" => "1f220178",
        "set-cookie"          => "1f280178",
      }.each { |name, expected| hex(encoder, [{name, "x"}]).should eq(expected) }
      encoder.dynamic_table_size.should eq(0)
    end

    it "accepts additional names in any case, including from one-shot iterators" do
      encoder = plain(sensitive_headers: ["X-Api-Key", "X-Token"].each)
      hex(encoder, HTTP::Headers{"X-Api-Key" => "s"}).should eq("1009782d6170692d6b65790173")
      hex(encoder, HTTP::Headers{"X-Token" => "t"}).should eq("1007782d746f6b656e0174")
      hex(encoder, [{"cookie", "x"}]).should eq("1f110178")
      Hpack::Encoder::SENSITIVE_HEADERS.includes?("x-api-key").should be_false
    end

    it "stops indexing a field after its name is added to sensitive_headers" do
      encoder = plain
      encoder.encode([{"x-secret", "1"}])
      encoder.sensitive_headers.add("x-secret")
      hex(encoder, [{"x-secret", "1"}]).should eq("1f2f0131")
    end

    it "isolates each encoder's sensitive header set from the defaults and other encoders" do
      first = plain
      first.sensitive_headers.delete("authorization")
      first.sensitive_headers.add("x-only-first")

      second = plain
      Hpack::Encoder::SENSITIVE_HEADERS.includes?("authorization").should be_true
      second.sensitive_headers.includes?("authorization").should be_true
      second.sensitive_headers.includes?("x-only-first").should be_false
      hex(second, [{"authorization", "x"}]).should eq("1f080178")
      second.dynamic_table_size.should eq(0)
    end

    it "never indexes marked fields, even if the tables contain them" do
      encoder = plain
      encoder.encode([{"x", "1"}])
      hex(encoder, [field("x", "1", sensitive: true)]).should eq("1f2f0131")
      hex(encoder, [field(":method", "GET", sensitive: true)]).should eq("1203474554")
      encoder.dynamic_table_size.should eq(34)
    end

    it "keeps the marking when forwarding decoded fields" do
      block = "100870617373776f726406736563726574".hexbytes # RFC 7541 C.2.3
      plain.encode(Hpack::Decoder.new.decode(block)).should eq(block)
    end
  end
end
