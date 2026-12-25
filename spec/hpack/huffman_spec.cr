require "../spec_helper"

# The table as printed in the RFC, independent of the one in src/.
private CODES = File.read_lines("#{__DIR__}/../fixtures/rfc7541_appendix_b.txt")
  .reject(&.starts_with?('#'))
  .map(&.split(" "))
  .map { |(_, code, length)| code.to_u32(16).to_s(2).rjust(length.to_i, '0') }

private EOS = CODES[256]

private def bytes(bits : String) : Bytes
  raise ArgumentError.new("Not whole bytes") unless bits.size.divisible_by?(8)
  Bytes.new(bits.size // 8) { |i| bits[i * 8, 8].to_u8(2) }
end

private def reference_encode(input : Bytes) : Bytes
  bits = input.join { |byte| CODES[byte] }
  bytes(bits.ljust((bits.size + 7) // 8 * 8, '1'))
end

# Decodes one bit at a time. Returns `nil` for invalid input.
private def reference_decode(input : Bytes) : Bytes?
  symbols = CODES.each_with_index.to_h
  output = IO::Memory.new
  code = ""
  input.each do |byte|
    byte.to_s(2).rjust(8, '0').each_char do |bit|
      code += bit
      next unless symbol = symbols[code]?
      return if symbol == 256
      output.write_byte(symbol.to_u8)
      code = ""
    end
  end
  output.to_slice if code.size < 8 && !code.includes?('0')
end

describe Hpack::Huffman do
  it "has a complete reference table" do
    CODES.size.should eq(257)
  end

  it "encodes and decodes every symbol with the code from the RFC" do
    256.times do |byte|
      # At every bit offset, and both in the middle and at the end of the input.
      8.times do |offset|
        input = Bytes.new(offset, '0'.ord.to_u8) + Bytes[byte] + Bytes.new(10, 'a'.ord.to_u8)
        [input, input[0, offset + 1]].each do |slice|
          string = String.new(slice)
          encoded = reference_encode(slice)
          Hpack::Huffman.encode(string).should eq(encoded)
          Hpack::Huffman.encoded_size(string).should eq(encoded.size)
          Hpack::Huffman.decode(encoded).to_slice.should eq(slice)
        end
      end
    end
  end

  it "agrees with the reference decoder on random bytes" do
    random = Random.new(1)
    accepted = 0
    20_000.times do
      # Many leading ones reach the long codes and EOS.
      input = random.random_bytes(random.rand(1..12))
      input[random.rand(input.size)] = 0xff if random.next_bool
      input[random.rand(input.size)] = 0xff if random.next_bool
      expected = reference_decode(input)
      actual = begin
        Hpack::Huffman.decode(input).to_slice
      rescue Hpack::HuffmanError
        nil
      end
      actual.should eq(expected), input.hexstring
      accepted += 1 if expected
    end
    accepted.should be > 1_000
  end

  it "handles empty strings" do
    Hpack::Huffman.encode("").should be_empty
    Hpack::Huffman.encoded_size("").should eq(0)
    Hpack::Huffman.decode(Bytes.empty).should eq("")
    io = IO::Memory.new
    Hpack::Huffman.encode("", io)
    io.should be_empty
  end

  it "handles strings around the internal buffer sizes" do
    random = Random.new(2)
    [127, 128, 129, 256, 2559, 2560, 2561, 4096, 100_000].each do |size|
      string = String.new(random.random_bytes(size))
      encoded = Hpack::Huffman.encode(string)
      encoded.size.should eq(Hpack::Huffman.encoded_size(string))
      Hpack::Huffman.decode(encoded).should eq(string)

      io = IO::Memory.new
      Hpack::Huffman.encode(string, io)
      io.to_slice.should eq(encoded)

      # The densest input: every 5 bits are a symbol.
      Hpack::Huffman.decode(Bytes.new(size // 5 * 5, 0_u8)).should eq("0" * (size // 5 * 8))
    end
  end

  it "refuses input whose result might not fit into a String" do
    # The size is checked before anything is read.
    input = Slice.new(Bytes[0].to_unsafe, 1_400_000_000)
    expect_raises(Hpack::HuffmanError, "Huffman string of 1400000000 bytes is too long") { Hpack::Huffman.decode(input) }
  end

  it "accepts up to 7 bits of padding and rejects more" do
    Hpack::Huffman.decode(bytes(CODES['a'.ord] + "111")).should eq("a")
    # "aaaaa" and one 8-bit code leave 7 bits.
    Hpack::Huffman.decode(bytes(CODES['a'.ord] * 5 + CODES['&'.ord] + "1" * 7)).should eq("aaaaa&")
    [bytes("1" * 8), bytes("1" * 16), bytes(CODES['a'.ord] + "1" * 11), bytes("1" * 24)].each do |input|
      expect_raises(Hpack::HuffmanError, "Huffman padding is longer than 7 bits") { Hpack::Huffman.decode(input) }
    end
  end

  it "rejects padding with a zero" do
    ["000", "110", "101", "011"].each do |padding|
      expect_raises(Hpack::HuffmanError, "Huffman padding is not all ones") do
        Hpack::Huffman.decode(bytes(CODES['a'.ord] + padding))
      end
    end
  end

  it "rejects EOS wherever it appears" do
    [
      EOS + "11",
      CODES['a'.ord] * 2 + EOS,
      EOS + CODES['a'.ord] * 10,
      CODES['a'.ord] * 14 + EOS + CODES['a'.ord] * 12,
    ].each do |bits|
      expect_raises(Hpack::HuffmanError, "Huffman string contains EOS") do
        Hpack::Huffman.decode(bytes(bits))
      end
    end
  end
end
