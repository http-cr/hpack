require "../spec_helper"

describe Hpack::DynamicTable do
  it "puts the newest entry first and evicts the oldest" do
    table = Hpack::DynamicTable.new(100)
    table.add(field("a", "1")) # 34 bytes each
    table.add(field("b", "2"))
    tuples(table.to_a).should eq([{"b", "2"}, {"a", "1"}])
    table.bytesize.should eq(68)

    table.add(field("c", "3"))
    tuples(table.to_a).should eq([{"c", "3"}, {"b", "2"}])
    table.bytesize.should eq(68)
  end

  it "fills up to exactly its capacity" do
    table = Hpack::DynamicTable.new(68)
    table.add(field("a", "1"))
    table.add(field("b", "2"))
    table.size.should eq(2)
    table.capacity = 68
    table.size.should eq(2)
    table.capacity = 67
    tuples(table.to_a).should eq([{"b", "2"}])
  end

  it "is emptied by a field that does not fit" do
    table = Hpack::DynamicTable.new(68)
    table.add(field("a", "1"))
    table.add(field("b", "x" * 36))
    table.should be_empty
    table.bytesize.should eq(0)
    table.add(field("b", "x" * 35))
    table.size.should eq(1)
  end
end

describe Hpack::SearchableDynamicTable do
  it "finds the newest of several equal entries" do
    table = Hpack::SearchableDynamicTable.new(4096)
    [{"a", "1"}, {"a", "2"}, {"b", "1"}, {"a", "1"}, {"c", "1"}].each { |entry| table.add(field(*entry)) }
    table.position(field("a", "1")).should eq(1)
    table.position(field("a", "2")).should eq(3)
    table.position(field("a", "3")).should be_nil
    table.name_position("a").should eq(1)
    table.name_position("b").should eq(2)
    table.name_position("d").should be_nil
  end

  it "keeps newer duplicates findable when an older one is evicted" do
    table = Hpack::SearchableDynamicTable.new(68)
    2.times { table.add(field("a", "1")) }
    table.capacity = 34
    table.size.should eq(1)
    table.position(field("a", "1")).should eq(0)
    table.name_position("a").should eq(0)
  end

  it "forgets evicted entries" do
    table = Hpack::SearchableDynamicTable.new(68)
    table.add(field("a", "1"))
    table.add(field("b", "x" * 100))
    table.position(field("a", "1")).should be_nil
    table.position(field("b", "x" * 100)).should be_nil
    table.name_position("b").should be_nil

    table.add(field("c", "1"))
    table.position(field("c", "1")).should eq(0)
    table.capacity = 0
    table.position(field("c", "1")).should be_nil
    table.name_position("c").should be_nil
  end
end
