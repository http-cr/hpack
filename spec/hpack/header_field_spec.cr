require "../spec_helper"

describe Hpack::HeaderField do
  it "counts 32 bytes of overhead in its size" do
    field("custom-key", "custom-header").size.should eq(55)
    field("", "").size.should eq(32)
  end

  it "compares name, value and sensitivity" do
    field("a", "b").should eq(field("a", "b"))
    field("a", "b").should_not eq(field("a", "c"))
    field("a", "b").should_not eq(field("a", "b", sensitive: true))
  end

  it "hides sensitive values when inspected" do
    field("a", "secret", sensitive: true).inspect.should eq(%(Hpack::HeaderField("a": [sensitive])))
    field("a", "secret", sensitive: true).to_s.should_not contain("secret")
    field("a", "b").inspect.should eq(%(Hpack::HeaderField("a": "b")))
  end

  describe "#valid?" do
    it "accepts exactly lowercase token characters in names" do
      allowed = ('a'..'z').to_a + ('0'..'9').to_a + "!#$%&'*+-.^_`|~".chars
      256.times do |byte|
        name = String.new(Bytes['x'.ord, byte, 'x'.ord])
        field(name, "").valid?.should eq(byte < 128 && allowed.includes?(byte.unsafe_chr)), "byte #{byte}"
      end
    end

    it "accepts one colon, only at the start of a name" do
      field(":path", "/").valid?.should be_true
      field("::path", "/").valid?.should be_false
      field("pa:th", "/").valid?.should be_false
    end

    it "rejects empty names" do
      field("", "x").valid?.should be_false
      field(":", "x").valid?.should be_false
    end

    it "rejects exactly NUL, LF and CR inside values" do
      256.times do |byte|
        value = String.new(Bytes['x'.ord, byte, 'x'.ord])
        field("a", value).valid?.should eq(!byte.in?(0, 10, 13)), "byte #{byte}"
      end
    end

    it "rejects spaces and tabs at either end of a value" do
      [" x", "x ", "\tx", "x\t", " ", "\t"].each { |value| field("a", value).valid?.should be_false }
      ["", "x", "x y", "x\ty"].each { |value| field("a", value).valid?.should be_true }
    end
  end

  describe "#validate!" do
    it "does nothing for valid fields" do
      field("a", "b").validate!
    end

    it "names the header but never shows the value" do
      expect_raises(Hpack::MalformedHeaderError, /\AInvalid header name: "Bad"\z/) { field("Bad", "secret").validate! }
      expect_raises(Hpack::MalformedHeaderError, /\AInvalid value for header "a"\z/) { field("a", "secret\n").validate! }
    end
  end
end
