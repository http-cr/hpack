# Compiles and runs the Crystal examples in README.md and in the doc comments.
#
#     crystal run tools/doc_examples.cr
#
# If an expression is followed by a comment `# => value`, on the same or the next line,
# the two must be equal.
SOURCES = ["README.md"] + Dir.glob("src/**/*.cr").sort!

private def examples(path : String) : Array({Int32, String})
  examples = [] of {Int32, String}
  code = nil
  start = 0
  File.read_lines(path).each_with_index(1) do |line, number|
    if path.ends_with?(".cr")
      next unless line.lstrip.starts_with?('#')
      line = line.lstrip.lchop('#').lchop(' ')
    end
    if code && line.starts_with?("```")
      examples << {start, code}
      code = nil
    elsif code
      code += "#{line}\n"
    elsif line == "```crystal" || (path.ends_with?(".cr") && line == "```")
      code = ""
      start = number + 1
    end
  end
  abort "Unterminated example in #{path}:#{start}" if code
  examples
end

private def indentation(line : String) : Int32
  line.size - line.lstrip.size
end

# Turns `expression # => value` into a check.
private def with_checks(code : String, location : String) : {String, Int32}
  checks = 0
  lines = [] of String
  code.gsub("\n# => ", " # => ").each_line do |line|
    expression, separator, expected = line.partition(" # => ")
    if separator.empty?
      lines << line
      next
    end
    start = lines.size
    if expression.lstrip.starts_with?(/[\])}]/)
      # The end of an expression that starts at the previous line with this indentation.
      start = lines.rindex! { |previous| indentation(previous) == indentation(expression) }
    end
    lines.insert(start, "check(#{location.inspect}, #{expected.strip}) do")
    lines << expression << "end"
    checks += 1
  end
  {lines.join('\n'), checks}
end

count = checks = 0
program = String.build do |io|
  io << <<-CRYSTAL
    require "./src/hpack"

    def check(location, expected, &)
      actual = yield
      abort "\#{location}: expected \#{expected.inspect}, got \#{actual.inspect}" if actual != expected
    end

    CRYSTAL
  SOURCES.each do |path|
    examples(path).each do |line, code|
      code = code.gsub(/^require "hpack[^"]*"$/m, "")
      code, found = with_checks(code, "#{path}:#{line}")
      io << "\ndef example_#{count}\n#{code}\nend\nexample_#{count}\n"
      count += 1
      checks += found
    end
  end
end
abort "Found no examples" if count == 0 || checks == 0

if ARGV.includes?("--print")
  puts program
  exit
end
status = Process.run("crystal", ["eval", program], output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
abort "The examples failed" unless status.success?
puts "Ran #{count} examples with #{checks} checks"
