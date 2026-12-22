module fifo(
    input wire clk, rst_n, wr_en, rd_en,
    input wire [15:0] din,
    output reg [15:0] dout,
    output wire empty, full
);
    reg [15:0] mem [0:7];
    reg [2:0] wr_ptr, rd_ptr;
    wire [2:0] next_wr = wr_ptr + 3'd1;
    wire [2:0] next_rd = rd_ptr + 3'd1;
    assign empty = wr_ptr == rd_ptr;
    assign full = next_wr == rd_ptr;
    wire write_ok = wr_en && !full;
    wire read_ok = rd_en && !empty;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            wr_ptr <= 0;
            rd_ptr <= 0;
            dout <= 0;
        end else begin
            if (write_ok) begin
                mem[wr_ptr] <= {1'b0,din[14:0]};
                wr_ptr <= next_wr;
            end
            if (read_ok) begin
                dout <= mem[rd_ptr];
                rd_ptr <= next_rd;
            end
        end
    end
endmodule
