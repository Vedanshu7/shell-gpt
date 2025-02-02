import React, { useState, useRef, useEffect } from 'react';
import { Send, Loader } from 'lucide-react';

function ChatInterface() {
  const [messages, setMessages] = useState([
    {
      type: 'assistant',
      content: "Hello! I'm your cloud infrastructure assistant. Please describe what kind of infrastructure you need, and I'll help you set it up."
    }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const messagesEndRef = useRef(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!input.trim()) return;

    const userMessage = { type: 'user', content: input };
    setMessages(prev => [...prev, userMessage]);
    setInput('');
    setLoading(true);

    try {
      // Mock API response for now
      await new Promise(resolve => setTimeout(resolve, 1000));
      const assistantMessage = {
        type: 'assistant',
        content: "I understand you need help with infrastructure. Could you please specify:",
        questions: [
          "What type of application are you planning to host?",
          "What's your expected user traffic?",
          "Do you have any specific budget constraints?"
        ]
      };
      setMessages(prev => [...prev, assistantMessage]);
    } catch (error) {
      console.error('Error:', error);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="container mx-auto p-4 max-w-4xl">
      <div className="bg-white rounded-lg shadow-lg min-h-[600px] flex flex-col">
        <div className="flex-1 p-4 overflow-y-auto">
          {messages.map((message, index) => (
            <div
              key={index}
              className={`p-4 rounded-lg mb-4 ${
                message.type === 'assistant' ? 'bg-gray-100' : 'bg-blue-50'
              }`}
            >
              <div>{message.content}</div>
              {message.questions && (
                <div className="mt-4 space-y-2">
                  {message.questions.map((question, qIndex) => (
                    <div
                      key={qIndex}
                      className="p-2 bg-white rounded cursor-pointer hover:bg-gray-50"
                      onClick={() => setInput(question)}
                    >
                      {question}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
          <div ref={messagesEndRef} />
        </div>

        <form onSubmit={handleSubmit} className="border-t p-4">
          <div className="flex gap-2">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Describe your infrastructure needs..."
              className="flex-1 rounded-lg border border-gray-300 px-4 py-2"
              disabled={loading}
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              className="bg-blue-500 text-white px-4 py-2 rounded-lg disabled:opacity-50"
            >
              {loading ? (
                <Loader className="w-5 h-5 animate-spin" />
              ) : (
                <Send className="w-5 h-5" />
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default ChatInterface;