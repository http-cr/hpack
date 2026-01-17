require "./spec_helper"

describe Hpack::Decoder do
  describe "#decode" do
    it "decodes indexed header field from static table" do
      decoder = Hpack::Decoder.new

      # Indexed header field: index 2 (:method GET)
      data = Bytes[0x82]
      headers = decoder.decode(data)

      headers[":method"].should eq("GET")
    end

    it "decodes literal header with indexing" do
      decoder = Hpack::Decoder.new

      # Literal header with incremental indexing
      # Index 0 (new name), 4 bytes "test", no huffman
      # Then 5 bytes "value"
      data = Bytes[
        0x40, # Literal with incremental indexing, index 0
        0x04, # Name length: 4
        't'.ord, 'e'.ord, 's'.ord, 't'.ord,
        0x05, # Value length: 5
        'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord,
      ]

      headers = decoder.decode(data)
      headers["test"].should eq("value")
    end

    it "decodes literal header without indexing" do
      decoder = Hpack::Decoder.new

      # Literal header without indexing
      # Index 0 (new name), 3 bytes "foo"
      # Then 3 bytes "bar"
      data = Bytes[
        0x00, # Literal without indexing, index 0
        0x03, # Name length: 3
        'f'.ord, 'o'.ord, 'o'.ord,
        0x03, # Value length: 3
        'b'.ord, 'a'.ord, 'r'.ord,
      ]

      headers = decoder.decode(data)
      headers["foo"].should eq("bar")
    end

    it "decodes multiple headers" do
      decoder = Hpack::Decoder.new

      # Two indexed headers: :method GET and :path /
      data = Bytes[0x82, 0x84]
      headers = decoder.decode(data)

      headers[":method"].should eq("GET")
      headers[":path"].should eq("/")
    end

    it "decodes header with indexed name from static table" do
      decoder = Hpack::Decoder.new

      # Literal header with incremental indexing
      # Index 1 (:authority), value "example.com"
      data = Bytes[
        0x41, # Literal with incremental indexing, index 1
        0x0b, # Value length: 11
        'e'.ord, 'x'.ord, 'a'.ord, 'm'.ord, 'p'.ord, 'l'.ord, 'e'.ord,
        '.'.ord, 'c'.ord, 'o'.ord, 'm'.ord,
      ]

      headers = decoder.decode(data)
      headers[":authority"].should eq("example.com")
    end

    it "handles empty header block" do
      decoder = Hpack::Decoder.new
      data = Bytes[]
      headers = decoder.decode(data)
      headers.should be_empty
    end

    it "maintains dynamic table across multiple decodes" do
      decoder = Hpack::Decoder.new

      # First decode: add custom header to dynamic table
      data1 = Bytes[
        0x40, # Literal with incremental indexing, index 0
        0x06, # Name length: 6
        'c'.ord, 'u'.ord, 's'.ord, 't'.ord, 'o'.ord, 'm'.ord,
        0x05, # Value length: 5
        'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord,
      ]
      decoder.decode(data1)

      # Second decode: reference the dynamic table entry
      # Dynamic table index = static table size + 1 = 61 + 1 = 62
      data2 = Bytes[0xBE] # 10111110 = indexed field, index 62
      headers = decoder.decode(data2)

      headers["custom"].should eq("value")
    end
  end

  describe "static table" do
    it "has correct number of entries" do
      Hpack::Decoder::STATIC_TABLE.size.should eq(61)
    end

    it "matches RFC 7541 Appendix A exactly" do
      # Verify every single entry matches the RFC specification
      expected = [
        {":authority", ""},
        {":method", "GET"},
        {":method", "POST"},
        {":path", "/"},
        {":path", "/index.html"},
        {":scheme", "http"},
        {":scheme", "https"},
        {":status", "200"},
        {":status", "204"},
        {":status", "206"},
        {":status", "304"},
        {":status", "400"},
        {":status", "404"},
        {":status", "500"},
        {"accept-charset", ""},
        {"accept-encoding", "gzip, deflate"},
        {"accept-language", ""},
        {"accept-ranges", ""},
        {"accept", ""},
        {"access-control-allow-origin", ""},
        {"age", ""},
        {"allow", ""},
        {"authorization", ""},
        {"cache-control", ""},
        {"content-disposition", ""},
        {"content-encoding", ""},
        {"content-language", ""},
        {"content-length", ""},
        {"content-location", ""},
        {"content-range", ""},
        {"content-type", ""},
        {"cookie", ""},
        {"date", ""},
        {"etag", ""},
        {"expect", ""},
        {"expires", ""},
        {"from", ""},
        {"host", ""},
        {"if-match", ""},
        {"if-modified-since", ""},
        {"if-none-match", ""},
        {"if-range", ""},
        {"if-unmodified-since", ""},
        {"last-modified", ""},
        {"link", ""},
        {"location", ""},
        {"max-forwards", ""},
        {"proxy-authenticate", ""},
        {"proxy-authorization", ""},
        {"range", ""},
        {"referer", ""},
        {"refresh", ""},
        {"retry-after", ""},
        {"server", ""},
        {"set-cookie", ""},
        {"strict-transport-security", ""},
        {"transfer-encoding", ""},
        {"user-agent", ""},
        {"vary", ""},
        {"via", ""},
        {"www-authenticate", ""},
      ]

      expected.each_with_index do |entry, index|
        Hpack::Decoder::STATIC_TABLE[index].should eq(entry),
          "Static table entry #{index + 1} mismatch"
      end
    end

    it "has correct first entry" do
      Hpack::Decoder::STATIC_TABLE[0].should eq({":authority", ""})
    end

    it "has correct last entry" do
      Hpack::Decoder::STATIC_TABLE[60].should eq({"www-authenticate", ""})
    end

    it "includes common pseudo-headers" do
      table = Hpack::Decoder::STATIC_TABLE
      table.any? { |entry| entry[0] == ":method" }.should be_true
      table.any? { |entry| entry[0] == ":path" }.should be_true
      table.any? { |entry| entry[0] == ":scheme" }.should be_true
      table.any? { |entry| entry[0] == ":status" }.should be_true
    end
  end

  describe "error conditions" do
    describe "invalid table indices" do
      it "raises on index 0" do
        decoder = Hpack::Decoder.new
        # Index 0 in an indexed header field is invalid
        data = Bytes[0x80] # 10000000 = indexed field with index 0
        expect_raises(Exception, /Invalid index: 0/) do
          decoder.decode(data)
        end
      end

      it "raises on out-of-bounds static table index" do
        decoder = Hpack::Decoder.new
        # Index 70 is beyond static table (size 61)
        data = Bytes[0xC6] # 11000110 = indexed field with index 70
        expect_raises(Exception, /Index out of bounds/) do
          decoder.decode(data)
        end
      end

      it "raises on out-of-bounds dynamic table index" do
        decoder = Hpack::Decoder.new
        # Index 62 (first dynamic table entry) but table is empty
        data = Bytes[0xBE] # 10111110 = indexed field with index 62
        expect_raises(Exception, /Index out of bounds/) do
          decoder.decode(data)
        end
      end
    end

    describe "integer decoding limits" do
      it "raises on too many continuation bytes" do
        decoder = Hpack::Decoder.new
        # Create an integer with 6+ continuation bytes
        data = Bytes[
          0xFF,                   # First byte (all bits set in 7-bit prefix)
          0x80, 0x80, 0x80, 0x80, # Continuation bytes 1-4
          0x80, 0x80,             # Continuation bytes 5-6 (exceeds limit)
        ]
        expect_raises(Exception, /exceeds maximum continuation bytes/) do
          decoder.decode(data)
        end
      end

      it "raises on incomplete integer encoding" do
        decoder = Hpack::Decoder.new
        # Integer with continuation bit set but no following byte
        data = Bytes[0xFF, 0x80] # Missing final byte
        expect_raises(Exception, /Incomplete integer encoding/) do
          decoder.decode(data)
        end
      end

      it "raises on incomplete header block" do
        decoder = Hpack::Decoder.new
        # Literal header that's cut off
        data = Bytes[
          0x40,             # Literal with indexing
          0x04,             # Name length: 4
          't'.ord, 'e'.ord, # Only 2 bytes instead of 4
        ]
        expect_raises(Exception) do
          decoder.decode(data)
        end
      end

      it "raises on incomplete string" do
        decoder = Hpack::Decoder.new
        # String length indicates 10 bytes but only 5 provided
        data = Bytes[
          0x40,                               # Literal with indexing
          0x0A,                               # Name length: 10
          't'.ord, 'e'.ord, 's'.ord, 't'.ord, # Only 4 bytes
        ]
        expect_raises(Exception) do
          decoder.decode(data)
        end
      end
    end

    describe "header name validation" do
      it "raises on uppercase header name" do
        decoder = Hpack::Decoder.new
        # Literal header with new name containing uppercase
        data = Bytes[
          0x40, # Literal with incremental indexing
          0x0B, # Name length: 11
          'C'.ord, 'o'.ord, 'n'.ord, 't'.ord, 'e'.ord, 'n'.ord, 't'.ord, '-'.ord,
          'T'.ord, 'y'.ord, 'p'.ord, 'e'.ord, # "Content-Type" with uppercase
          0x04,                               # Value length: 4
          't'.ord, 'e'.ord, 'x'.ord, 't'.ord,
        ]
        expect_raises(Exception, /contains uppercase character/) do
          decoder.decode(data)
        end
      end
    end

    describe "dynamic table size updates" do
      it "handles zero size update" do
        decoder = Hpack::Decoder.new
        # Add entry first
        data1 = Bytes[
          0x40, # Literal with indexing
          0x04, # Name length
          't'.ord, 'e'.ord, 's'.ord, 't'.ord,
          0x05, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord,
        ]
        decoder.decode(data1)

        # Size update to 0 should clear table
        data2 = Bytes[0x20] # 00100000 = size update with size 0
        decoder.decode(data2)

        # Verify table is empty by trying to reference it
        data3 = Bytes[0xBE] # Index 62 (first dynamic table entry)
        expect_raises(Exception, /Index out of bounds/) do
          decoder.decode(data3)
        end
      end

      it "handles multiple size updates in sequence" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # Multiple size updates followed by header
        data = Bytes[
          0x3F, 0xE1, 0x1F, # Size update to 4096 (0x1000)
          0x20,             # Size update to 0
          0x28,             # Size update to 8
          0x82,             # :method GET (indexed)
        ]

        headers = decoder.decode(data)
        headers[":method"].should eq("GET")
      end

      it "applies size update before processing headers" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # Add entry to dynamic table
        data1 = Bytes[
          0x40, # Literal with indexing
          0x04, # Name length
          't'.ord, 'e'.ord, 's'.ord, 't'.ord,
          0x05, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord,
        ]
        decoder.decode(data1)

        # Size update to 100 should clear old entry, then add new entry
        data2 = Bytes[
          0x3F, 0x45, # Size update to 100
          0x40,       # Literal with indexing
          0x03,       # Name length
          'n'.ord, 'e'.ord, 'w'.ord,
          0x05, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord,
        ]
        decoder.decode(data2)

        # Old entry should be gone, new entry at index 62
        data3 = Bytes[0xBE] # Index 62
        headers = decoder.decode(data3)
        headers["new"].should eq("value")
      end
    end

    describe "Huffman-encoded strings" do
      it "decodes Huffman-encoded header value" do
        decoder = Hpack::Decoder.new
        # Literal with Huffman-encoded value
        huffman_encoded = Hpack::Huffman.encode("test-value")
        data = Bytes[
          0x40, # Literal with indexing
          0x04, # Name length
          't'.ord, 'e'.ord, 's'.ord, 't'.ord,
          (0x80 | huffman_encoded.size).to_u8, # Value length with Huffman bit
        ] + huffman_encoded

        headers = decoder.decode(data)
        headers["test"].should eq("test-value")
      end

      it "decodes Huffman-encoded header name" do
        decoder = Hpack::Decoder.new
        huffman_name = Hpack::Huffman.encode("custom")
        huffman_value = Hpack::Huffman.encode("value")

        data = Bytes[
          0x40,                             # Literal with indexing
          (0x80 | huffman_name.size).to_u8, # Name length with Huffman bit
        ] + huffman_name + Bytes[
          (0x80 | huffman_value.size).to_u8, # Value length with Huffman bit
        ] + huffman_value

        headers = decoder.decode(data)
        headers["custom"].should eq("value")
      end
    end

    describe "never indexed literal" do
      it "decodes never indexed literal without adding to table" do
        decoder = Hpack::Decoder.new

        # Never indexed literal
        data = Bytes[
          0x10, # 00010000 = never indexed, index 0
          0x04, # Name length
          't'.ord, 'e'.ord, 's'.ord, 't'.ord,
          0x05, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord,
        ]

        headers = decoder.decode(data)
        headers["test"].should eq("value")

        # Try to reference dynamic table - should be empty
        data2 = Bytes[0xBE] # Index 62
        expect_raises(Exception, /Index out of bounds/) do
          decoder.decode(data2)
        end
      end

      it "decodes never indexed with indexed name" do
        decoder = Hpack::Decoder.new

        # Never indexed with :authority (index 1)
        data = Bytes[
          0x11, # 00010001 = never indexed, index 1
          0x0b, # Value length: 11
          'e'.ord, 'x'.ord, 'a'.ord, 'm'.ord, 'p'.ord, 'l'.ord, 'e'.ord,
          '.'.ord, 'c'.ord, 'o'.ord, 'm'.ord,
        ]

        headers = decoder.decode(data)
        headers[":authority"].should eq("example.com")
      end
    end

    describe "dynamic table eviction" do
      it "evicts entries when table is full" do
        # Small table for testing
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 100)

        # Add first entry
        data1 = Bytes[
          0x40, # Literal with indexing
          0x06, # Name length
          'h'.ord, 'e'.ord, 'a'.ord, 'd'.ord, 'e'.ord, 'r'.ord,
          0x06, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord, '1'.ord,
        ]
        decoder.decode(data1)

        # Add second entry (should evict first due to size)
        data2 = Bytes[
          0x40, # Literal with indexing
          0x06, # Name length
          'o'.ord, 't'.ord, 'h'.ord, 'e'.ord, 'r'.ord, '1'.ord,
          0x06, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord, '2'.ord,
        ]
        decoder.decode(data2)

        # Add third entry
        data3 = Bytes[
          0x40, # Literal with indexing
          0x06, # Name length
          'o'.ord, 't'.ord, 'h'.ord, 'e'.ord, 'r'.ord, '2'.ord,
          0x06, # Value length
          'v'.ord, 'a'.ord, 'l'.ord, 'u'.ord, 'e'.ord, '3'.ord,
        ]
        decoder.decode(data3)

        # First entry should be evicted
        # Dynamic table now has: other2 (index 62), other1 (index 63)
        # Try to reference index 64 (would be third entry if no eviction)
        data4 = Bytes[0xC0] # Index 64
        expect_raises(Exception, /Index out of bounds/) do
          decoder.decode(data4)
        end
      end

      it "does not add oversized entries" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 50)

        # Try to add entry larger than max size
        large_value = "x" * 100
        data = Bytes[0x40, 0x04] + # Literal with indexing
               "test".to_slice + Bytes[large_value.bytesize.to_u8] + large_value.to_slice

        headers = decoder.decode(data)
        headers["test"].should eq(large_value)

        # Entry should not be in dynamic table
        data2 = Bytes[0xBE] # Index 62
        expect_raises(Exception, /Index out of bounds/) do
          decoder.decode(data2)
        end
      end
    end
  end

  describe "RFC 7541 Appendix C examples" do
    describe "C.2.1 Literal Header Field with Incremental Indexing" do
      it "decodes example correctly" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 256)

        # custom-key: custom-header
        data = Bytes[
          0x40, # Literal with incremental indexing, index 0
          0x0a, # Name length: 10
          'c'.ord, 'u'.ord, 's'.ord, 't'.ord, 'o'.ord, 'm'.ord, '-'.ord, 'k'.ord, 'e'.ord, 'y'.ord,
          0x0d, # Value length: 13
          'c'.ord, 'u'.ord, 's'.ord, 't'.ord, 'o'.ord, 'm'.ord, '-'.ord,
          'h'.ord, 'e'.ord, 'a'.ord, 'd'.ord, 'e'.ord, 'r'.ord,
        ]

        headers = decoder.decode(data)
        headers["custom-key"].should eq("custom-header")
      end
    end

    describe "C.2.4 Literal Header Field with Incremental Indexing — Indexed Name" do
      it "decodes example correctly" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 256)

        # :path: /sample/path
        data = Bytes[
          0x44, # Literal with incremental indexing, index 4 (:path)
          0x0c, # Value length: 12
          '/'.ord, 's'.ord, 'a'.ord, 'm'.ord, 'p'.ord, 'l'.ord, 'e'.ord, '/'.ord,
          'p'.ord, 'a'.ord, 't'.ord, 'h'.ord,
        ]

        headers = decoder.decode(data)
        headers[":path"].should eq("/sample/path")
      end
    end

    describe "C.3 Request Examples without Huffman Coding" do
      it "decodes C.3.1 First Request" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # First request
        data = Bytes[
          0x82, # :method: GET (indexed 2)
          0x86, # :scheme: http (indexed 6)
          0x84, # :path: / (indexed 4)
          0x41, # :authority with indexed name (1)
          0x0f, # Value length: 15
          'w'.ord, 'w'.ord, 'w'.ord, '.'.ord, 'e'.ord, 'x'.ord, 'a'.ord, 'm'.ord,
          'p'.ord, 'l'.ord, 'e'.ord, '.'.ord, 'c'.ord, 'o'.ord, 'm'.ord,
        ]

        headers = decoder.decode(data)
        headers[":method"].should eq("GET")
        headers[":scheme"].should eq("http")
        headers[":path"].should eq("/")
        headers[":authority"].should eq("www.example.com")
      end

      it "decodes C.3.2 Second Request" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # First request (to populate dynamic table)
        data1 = Bytes[
          0x82, # :method: GET
          0x86, # :scheme: http
          0x84, # :path: /
          0x41, # :authority
          0x0f, # Value length: 15
          'w'.ord, 'w'.ord, 'w'.ord, '.'.ord, 'e'.ord, 'x'.ord, 'a'.ord, 'm'.ord,
          'p'.ord, 'l'.ord, 'e'.ord, '.'.ord, 'c'.ord, 'o'.ord, 'm'.ord,
        ]
        decoder.decode(data1)

        # Second request
        data2 = Bytes[
          0x82, # :method: GET
          0x86, # :scheme: http
          0x84, # :path: /
          0xbe, # :authority: www.example.com (indexed 62)
          0x58, # cache-control: no-cache (literal with indexed name)
          0x08, # Value length: 8
          'n'.ord, 'o'.ord, '-'.ord, 'c'.ord, 'a'.ord, 'c'.ord, 'h'.ord, 'e'.ord,
        ]

        headers = decoder.decode(data2)
        headers[":method"].should eq("GET")
        headers[":scheme"].should eq("http")
        headers[":path"].should eq("/")
        headers[":authority"].should eq("www.example.com")
        headers["cache-control"].should eq("no-cache")
      end
    end

    describe "C.5 Response Examples without Huffman Coding" do
      it "decodes C.5.1 First Response" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 256)

        # :status: 302
        # cache-control: private
        # date: Mon, 21 Oct 2013 20:13:21 GMT
        # location: https://www.example.com
        data = Bytes[
          0x48, # :status (indexed name 8)
          0x03, # Value length: 3
          '3'.ord, '0'.ord, '2'.ord,
          0x58, # cache-control (indexed name 24)
          0x07, # Value length: 7
          'p'.ord, 'r'.ord, 'i'.ord, 'v'.ord, 'a'.ord, 't'.ord, 'e'.ord,
          0x61, # date (indexed name 33)
          0x1d, # Value length: 29
          'M'.ord, 'o'.ord, 'n'.ord, ','.ord, ' '.ord, '2'.ord, '1'.ord, ' '.ord,
          'O'.ord, 'c'.ord, 't'.ord, ' '.ord, '2'.ord, '0'.ord, '1'.ord, '3'.ord,
          ' '.ord, '2'.ord, '0'.ord, ':'.ord, '1'.ord, '3'.ord, ':'.ord, '2'.ord,
          '1'.ord, ' '.ord, 'G'.ord, 'M'.ord, 'T'.ord,
          0x6e, # location (indexed name 46)
          0x17, # Value length: 23
          'h'.ord, 't'.ord, 't'.ord, 'p'.ord, 's'.ord, ':'.ord, '/'.ord, '/'.ord,
          'w'.ord, 'w'.ord, 'w'.ord, '.'.ord, 'e'.ord, 'x'.ord, 'a'.ord, 'm'.ord,
          'p'.ord, 'l'.ord, 'e'.ord, '.'.ord, 'c'.ord, 'o'.ord, 'm'.ord,
        ]

        headers = decoder.decode(data)
        headers[":status"].should eq("302")
        headers["cache-control"].should eq("private")
        headers["date"].should eq("Mon, 21 Oct 2013 20:13:21 GMT")
        headers["location"].should eq("https://www.example.com")
      end
    end

    describe "C.4 Request Examples with Huffman Coding" do
      it "decodes C.4.1 First Request" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # :method: GET, :scheme: http, :path: /, :authority: www.example.com
        data = Bytes[
          0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2,
          0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
          0xff,
        ]

        headers = decoder.decode(data)
        headers[":method"].should eq("GET")
        headers[":scheme"].should eq("http")
        headers[":path"].should eq("/")
        headers[":authority"].should eq("www.example.com")
      end

      it "decodes C.4.2 Second Request" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # First request to populate table
        data1 = Bytes[
          0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2,
          0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
          0xff,
        ]
        decoder.decode(data1)

        # Second request
        data2 = Bytes[
          0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb,
          0x10, 0x64, 0x9c, 0xbf,
        ]

        headers = decoder.decode(data2)
        headers[":method"].should eq("GET")
        headers[":scheme"].should eq("http")
        headers[":path"].should eq("/")
        headers[":authority"].should eq("www.example.com")
        headers["cache-control"].should eq("no-cache")
      end

      it "decodes C.4.3 Third Request" do
        decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

        # First two requests to populate table
        data1 = Bytes[
          0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2,
          0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
          0xff,
        ]
        decoder.decode(data1)

        data2 = Bytes[
          0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb,
          0x10, 0x64, 0x9c, 0xbf,
        ]
        decoder.decode(data2)

        # Third request
        data3 = Bytes[
          0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8,
          0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89, 0x25,
          0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
        ]

        headers = decoder.decode(data3)
        headers[":method"].should eq("GET")
        headers[":scheme"].should eq("https")
        headers[":path"].should eq("/index.html")
        headers[":authority"].should eq("www.example.com")
        headers["custom-key"].should eq("custom-value")
      end
    end
  end
end
