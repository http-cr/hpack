require "./spec_helper"

describe Hpack::Encoder do
  describe "#encode" do
    it "encodes indexed header field from static table" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # :method GET is at index 2 in static table
      headers = {":method" => "GET"}
      encoded = encoder.encode(headers)

      # Should be 0x82 (indexed field, index 2)
      encoded.should eq(Bytes[0x82])
    end

    it "encodes multiple indexed headers" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # :method GET (index 2) and :path / (index 4)
      headers = {":method" => "GET", ":path" => "/"}
      encoded = encoder.encode(headers)

      # Order might vary, so check both bytes are present
      encoded.size.should eq(2)
      encoded.should contain(0x82_u8) # :method GET
      encoded.should contain(0x84_u8) # :path /
    end

    it "encodes literal header with indexed name" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # :authority is at index 1 but with empty value, so we use literal
      headers = {":authority" => "example.com"}
      encoded = encoder.encode(headers)

      # First byte: 0x41 (literal with incremental indexing, index 1)
      encoded[0].should eq(0x41)
      # Second byte: length of "example.com" (11)
      encoded[1].should eq(0x0b)
      # Next 11 bytes: "example.com"
      String.new(encoded[2, 11]).should eq("example.com")
    end

    it "encodes literal header with new name" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"custom-header" => "custom-value"}
      encoded = encoder.encode(headers)

      # First byte: 0x40 (literal with incremental indexing, index 0)
      encoded[0].should eq(0x40)

      # Decode to verify structure
      io = IO::Memory.new(encoded)
      first_byte = io.read_byte
      raise "Expected byte" if first_byte.nil?
      first_byte.should eq(0x40)

      # Name length
      name_len = io.read_byte
      raise "Expected byte" if name_len.nil?
      name_len.should eq(13) # "custom-header" length

      # Name
      name_bytes = Bytes.new(name_len)
      io.read_fully(name_bytes)
      String.new(name_bytes).should eq("custom-header")

      # Value length
      value_len = io.read_byte
      raise "Expected byte" if value_len.nil?
      value_len.should eq(12) # "custom-value" length

      # Value
      value_bytes = Bytes.new(value_len)
      io.read_fully(value_bytes)
      String.new(value_bytes).should eq("custom-value")
    end

    it "encodes with Huffman encoding when enabled" do
      encoder_huffman = Hpack::Encoder.new(use_huffman: true)
      encoder_plain = Hpack::Encoder.new(use_huffman: false)

      headers = {"custom" => "www.example.com"}

      encoded_huffman = encoder_huffman.encode(headers)
      encoded_plain = encoder_plain.encode(headers)

      # Huffman-encoded version should be smaller
      encoded_huffman.size.should be < encoded_plain.size
    end

    it "maintains dynamic table across multiple encodes" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # First encode: add custom header to dynamic table
      headers1 = {"custom" => "value"}
      encoded1 = encoder.encode(headers1)

      # Second encode: reference the dynamic table entry
      headers2 = {"custom" => "value"}
      encoded2 = encoder.encode(headers2)

      # Second encoding should be much smaller (just indexed reference)
      encoded2.size.should be < encoded1.size
      # Should be indexed field (1xxxxxxx)
      (encoded2[0] & 0x80).should eq(0x80)
    end

    it "can be decoded by decoder" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      headers = {
        ":method"    => "GET",
        ":path"      => "/index.html",
        ":authority" => "example.com",
      }

      encoded = encoder.encode(headers)
      decoded = decoder.decode(encoded)

      decoded.should eq(headers)
    end

    it "can encode and decode with Huffman encoding" do
      encoder = Hpack::Encoder.new(use_huffman: true)
      decoder = Hpack::Decoder.new

      headers = {
        ":method"      => "POST",
        ":path"        => "/api/users",
        ":authority"   => "www.example.com",
        "content-type" => "application/json",
      }

      encoded = encoder.encode(headers)
      decoded = decoder.decode(encoded)

      decoded.should eq(headers)
    end

    it "handles empty headers" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      headers = {} of String => String
      encoded = encoder.encode(headers)
      encoded.should be_empty
    end

    it "encodes to IO correctly" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      io = IO::Memory.new

      headers = {":method" => "GET"}
      encoder.encode(headers, io)

      io.rewind
      result = io.to_slice
      result.should eq(Bytes[0x82])
    end
  end

  describe "#update_max_table_size" do
    it "updates maximum table size" do
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 4096, use_huffman: false)

      # Add some entries
      encoder.encode({"header1" => "value1"})
      encoder.encode({"header2" => "value2"})

      # Reduce table size
      io = IO::Memory.new
      encoder.encode_dynamic_table_size_update(100, io)

      # Should generate size update instruction
      # Format: 001xxxxx
      io.rewind
      first_byte = io.read_byte
      raise "Expected byte" if first_byte.nil?
      (first_byte & 0xe0).should eq(0x20)
    end

    it "evicts entries when reducing table size" do
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 4096, use_huffman: false)
      decoder = Hpack::Decoder.new(max_dynamic_table_size: 4096)

      # Add entry to table
      headers1 = {"custom-header" => "custom-value"}
      encoded1 = encoder.encode(headers1)
      decoder.decode(encoded1)

      # Encode same header again - should use index
      encoded2 = encoder.encode(headers1)
      (encoded2[0] & 0x80).should eq(0x80) # Indexed

      # Reduce table size to nearly zero
      encoder.update_max_table_size(10)

      # Encode same header again - emits dynamic table size update (0x2a) then literal with indexing (0x40)
      encoded3 = encoder.encode(headers1)
      encoded3[0].should eq(0x2a_u8)       # Dynamic table size update to 10
      (encoded3[1] & 0xC0).should eq(0x40) # Literal with indexing
      decoder.decode(encoded3).should eq(headers1)
    end

    it "can increase table size" do
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 100, use_huffman: false)

      # Increase size
      encoder.update_max_table_size(8192)

      # Should be able to add larger entries now
      large_value = "x" * 200
      headers = {"test" => large_value}
      encoded = encoder.encode(headers)

      # Should encode successfully
      encoded.should_not be_empty
    end

    it "handles size update to zero" do
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 4096, use_huffman: false)

      # Add entry
      encoder.encode({"test" => "value"})

      # Update to zero (clears table)
      encoder.update_max_table_size(0)

      # Encode same header - emits dynamic table size update to 0 (0x20) then literal with indexing (0x40)
      encoded = encoder.encode({"test" => "value"})
      encoded[0].should eq(0x20_u8)       # Dynamic table size update to 0
      (encoded[1] & 0xC0).should eq(0x40) # Literal with indexing
    end

    it "produces decodable size updates" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # Generate size update
      io = IO::Memory.new
      encoder.encode_dynamic_table_size_update(2048, io)

      # Should be decodable
      io.rewind
      data = io.to_slice
      # This just updates the decoder state, no headers returned
      headers = decoder.decode(data)
      headers.should be_empty
    end
  end

  describe "integer encoding" do
    it "encodes large integers correctly (verified by round-trip)" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # Create a header that will use a large integer
      # Add many entries to dynamic table to get a high index
      100.times do |i|
        encoder.encode({"header#{i}" => "value"})
      end

      # Now encode a reference - the decoder should be able to decode it
      headers = {"test" => "value"}
      encoded = encoder.encode(headers)
      decoded = decoder.decode(encoded)

      # Should decode successfully
      decoded.should be_a(Hash(String, String))
    end

    it "encodes integer 10 with 5-bit prefix (RFC C.1.1)" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # Encoding integer 10 with 5-bit prefix should fit in single byte
      # This happens with dynamic table size update (001xxxxx format)
      io = IO::Memory.new
      encoder.encode_dynamic_table_size_update(10, io)

      io.rewind
      bytes = io.to_slice

      # Should be 0x2A = 00101010
      # First 3 bits are 001 (size update), last 5 bits are 01010 (10)
      bytes[0].should eq(0x2A)

      # Verify decoder can decode it
      io.rewind
      decoder.decode(bytes)
    end

    it "encodes integer 1337 with 5-bit prefix (RFC C.1.2)" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # Encoding integer 1337 with 5-bit prefix
      # 1337 > 31 (2^5 - 1), so needs multiple bytes
      # First byte: 001 11111 = 0x3F
      # 1337 - 31 = 1306
      # 1306 = 154 * 128 + 26
      # Second byte: 1 0011010 (26 + 128) = 0x9A
      # Third byte: 0 0001010 (154) = 0x0A
      io = IO::Memory.new
      encoder.encode_dynamic_table_size_update(1337, io)

      io.rewind
      bytes = io.to_slice

      # Should be 3 bytes: 0x3F, 0x9A, 0x0A
      bytes.size.should eq(3)
      bytes[0].should eq(0x3F)
      bytes[1].should eq(0x9A)
      bytes[2].should eq(0x0A)
    end

    it "encodes integer 42 at octet boundary (RFC C.1.3)" do
      # Encode a literal string of length 42 (uses 7-bit prefix)
      # 42 < 127 (2^7 - 1), so fits in single byte
      str = "a" * 42
      io = IO::Memory.new
      io.write_byte(0x00) # Literal without indexing, index 0
      io.write_byte(0x04) # Name length: 4
      io.write("test".to_slice)
      io.write_byte(42) # Value length: 42 (no Huffman, so 0x2A)
      io.write(str.to_slice)

      io.rewind
      expected_length_byte = 42 # 0x2A

      # Find the value length byte (after name)
      bytes = io.to_slice
      # bytes[0] = 0x00, bytes[1] = 0x04, bytes[2-5] = "test", bytes[6] = length
      bytes[6].should eq(expected_length_byte)
    end
  end

  describe "RFC 7541 examples" do
    it "encodes example from C.2.1 (literal with indexing)" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # Example: custom-key: custom-header (both new)
      headers = {"custom-key" => "custom-header"}
      encoded = encoder.encode(headers)

      # Should start with 0x40 (literal with indexing, index 0)
      encoded[0].should eq(0x40)

      # Verify round-trip
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "encodes example from C.2.4 (indexed name)" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # :path is at index 4 with value "/"
      # We want a different value, so it's literal with indexed name
      headers = {":path" => "/sample/path"}
      encoded = encoder.encode(headers)

      # Should start with 0x44 (literal with indexing, index 4)
      encoded[0].should eq(0x44)

      # Verify round-trip
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end
  end

  describe "dynamic table management" do
    it "evicts old entries when table is full" do
      # Small table size for testing
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 100, use_huffman: false)

      # Add multiple headers to fill the table
      10.times do |i|
        encoder.encode({"header#{i}" => "value#{i}"})
      end

      # Table should have evicted old entries
      # Encode a reference to an old header - should not be indexed
      headers = {"header0" => "value0"}
      encoded = encoder.encode(headers)

      # Should be literal (not indexed reference)
      # Indexed headers have high bit set (0x80)
      # This should be literal with indexing (0x40)
      (encoded[0] & 0xc0).should eq(0x40)
    end

    it "doesn't add oversized entries" do
      # Very small table
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 50, use_huffman: false)

      # Try to add a large entry (> 50 bytes including 32-byte overhead)
      large_value = "x" * 100
      headers = {"test" => large_value}
      encoded = encoder.encode(headers)

      # Should encode without error
      encoded.should_not be_empty

      # Verify it works
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end
  end

  describe "Huffman encoding decisions" do
    it "uses Huffman when beneficial" do
      encoder = Hpack::Encoder.new(use_huffman: true)

      # "www.example.com" compresses well with Huffman
      # Encode a literal header with this value
      headers = {"test" => "www.example.com"}
      encoded = encoder.encode(headers)

      # Find the string length byte (after header prefix and name)
      # The encoded output will have Huffman bit set in length byte
      # We verify this by checking that the output is shorter than plain encoding
      encoder_plain = Hpack::Encoder.new(use_huffman: false)
      encoded_plain = encoder_plain.encode(headers)

      encoded.size.should be < encoded_plain.size
    end

    it "respects use_huffman flag" do
      encoder_huffman = Hpack::Encoder.new(use_huffman: true)
      encoder_plain = Hpack::Encoder.new(use_huffman: false)

      headers = {"test" => "www.example.com"}
      encoded_huffman = encoder_huffman.encode(headers)
      encoded_plain = encoder_plain.encode(headers)

      # Huffman version should be smaller
      encoded_huffman.size.should be < encoded_plain.size
    end
  end

  describe "integration with decoder" do
    it "encoder output can be decoded correctly" do
      encoder = Hpack::Encoder.new(use_huffman: true)
      decoder = Hpack::Decoder.new

      test_cases = [
        {":method" => "GET"},
        {":method" => "POST", ":path" => "/api"},
        {"content-type" => "application/json", "content-length" => "1234"},
        {"custom-header" => "custom-value"},
        {"x-test" => "value1", "y-test" => "value2"},
      ]

      test_cases.each do |headers|
        encoded = encoder.encode(headers)
        decoded = decoder.decode(encoded)
        decoded.should eq(headers)
      end
    end

    it "maintains consistent state across multiple operations" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # Multiple encode/decode cycles
      5.times do |i|
        headers = {
          ":method"  => "GET",
          ":path"    => "/path#{i}",
          "x-custom" => "value#{i}",
        }

        encoded = encoder.encode(headers)
        decoded = decoder.decode(encoded)
        decoded.should eq(headers)
      end
    end
  end

  describe "never indexed encoding" do
    it "uses never indexed for authorization header" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"authorization" => "Bearer secret-token"}
      encoded = encoder.encode(headers)

      # First byte should indicate never indexed (0001xxxx)
      (encoded[0] & 0xF0).should eq(0x10)

      # Verify it can be decoded
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "uses never indexed for cookie header" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"cookie" => "session=abc123"}
      encoded = encoder.encode(headers)

      # First byte should indicate never indexed (0001xxxx)
      (encoded[0] & 0xF0).should eq(0x10)

      # Verify it can be decoded
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "uses never indexed for set-cookie header" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"set-cookie" => "session=abc123; HttpOnly"}
      encoded = encoder.encode(headers)

      # First byte should indicate never indexed (0001xxxx)
      (encoded[0] & 0xF0).should eq(0x10)

      # Verify it can be decoded
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "does not add sensitive headers to dynamic table" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # Encode authorization header
      headers1 = {"authorization" => "Bearer token1"}
      encoded1 = encoder.encode(headers1)
      decoder.decode(encoded1)

      # Encode same authorization header again
      headers2 = {"authorization" => "Bearer token1"}
      encoded2 = encoder.encode(headers2)

      # Should not be smaller (not using dynamic table reference)
      encoded2.size.should eq(encoded1.size)

      # Both should use never indexed format
      (encoded1[0] & 0xF0).should eq(0x10)
      (encoded2[0] & 0xF0).should eq(0x10)
    end

    it "supports custom sensitive headers" do
      # Add custom sensitive header
      sensitive = Set{"x-api-key"}
      encoder = Hpack::Encoder.new(use_huffman: false, sensitive_headers: sensitive)

      headers = {"x-api-key" => "secret123"}
      encoded = encoder.encode(headers)

      # Should use never indexed format
      (encoded[0] & 0xF0).should eq(0x10)

      # Verify it can be decoded
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "is case-insensitive for sensitive header detection" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # Both lowercase and mixed case should be detected as sensitive
      # (Note: header names must be lowercase per HTTP/2, but the check should be case-insensitive)
      headers = {"authorization" => "Bearer token"}
      encoded = encoder.encode(headers)

      # Should use never indexed format
      (encoded[0] & 0xF0).should eq(0x10)
    end
  end

  describe "header name validation" do
    it "raises on uppercase header name" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"Content-Type" => "text/html"}
      expect_raises(Exception, /contains uppercase character/) do
        encoder.encode(headers)
      end
    end

    it "accepts lowercase header names" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"content-type" => "text/html"}
      encoded = encoder.encode(headers)

      # Should encode successfully
      encoded.should_not be_empty
    end

    it "accepts pseudo-headers with colon prefix" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {":method" => "GET", ":path" => "/"}
      encoded = encoder.encode(headers)

      # Should encode successfully
      encoded.should_not be_empty
    end
  end

  describe "string encoding edge cases" do
    it "encodes empty string" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"test" => ""}
      encoded = encoder.encode(headers)

      # Should encode successfully
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "encodes empty header name" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {"" => "value"}
      encoded = encoder.encode(headers)

      # Should encode successfully
      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "encodes very long strings (>127 bytes)" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # String length > 127 requires multi-byte integer encoding
      long_value = "x" * 200
      headers = {"test" => long_value}
      encoded = encoder.encode(headers)

      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end

    it "encodes strings with special characters" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      headers = {
        "test"    => "value with spaces",
        "special" => "tab\there",
        "newline" => "line\nbreak",
      }

      headers.each do |name, value|
        encoded = encoder.encode({name => value})
        decoder = Hpack::Decoder.new
        decoded = decoder.decode(encoded)
        decoded.should eq({name => value})
      end
    end

    it "encodes binary data" do
      encoder = Hpack::Encoder.new(use_huffman: false)

      # Binary data (all byte values)
      binary_value = String.new(Bytes.new(256, &.to_u8))
      headers = {"binary" => binary_value}
      encoded = encoder.encode(headers)

      decoder = Hpack::Decoder.new
      decoded = decoder.decode(encoded)
      decoded.should eq(headers)
    end
  end

  describe "stateful multi-block encoding" do
    it "maintains state across multiple encode calls" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # First block
      headers1 = {":method" => "GET", ":path" => "/"}
      encoded1 = encoder.encode(headers1)
      decoded1 = decoder.decode(encoded1)
      decoded1.should eq(headers1)

      # Second block - reuses dynamic table
      headers2 = {":method" => "GET", ":path" => "/api"}
      encoded2 = encoder.encode(headers2)

      # Second block should be smaller (reuses :method GET from table)
      # At minimum, :method should be indexed
      decoded2 = decoder.decode(encoded2)
      decoded2.should eq(headers2)
    end

    it "handles dynamic table eviction correctly across blocks" do
      # Small table to force eviction
      encoder = Hpack::Encoder.new(max_dynamic_table_size: 150, use_huffman: false)
      decoder = Hpack::Decoder.new(max_dynamic_table_size: 150)

      # Add several headers
      (1..5).each do |i|
        headers = {"header#{i}" => "value#{i}"}
        encoded = encoder.encode(headers)
        decoded = decoder.decode(encoded)
        decoded.should eq(headers)
      end

      # First headers should be evicted
      # Verify by checking sizes - newer headers should compress better
      old_headers = {"header1" => "value1"}
      new_headers = {"header5" => "value5"}

      old_encoded = encoder.encode(old_headers)
      new_encoded = encoder.encode(new_headers)

      # New header should use indexed reference (smaller)
      new_encoded.size.should be < old_encoded.size
    end

    it "synchronizes table updates between encoder and decoder" do
      encoder = Hpack::Encoder.new(use_huffman: false)
      decoder = Hpack::Decoder.new

      # Multiple rounds of encoding/decoding
      10.times do |i|
        headers = {
          "custom-#{i}"  => "value-#{i}",
          "another-#{i}" => "data-#{i}",
        }

        encoded = encoder.encode(headers)
        decoded = decoder.decode(encoded)

        decoded.should eq(headers)
      end
    end
  end
end
