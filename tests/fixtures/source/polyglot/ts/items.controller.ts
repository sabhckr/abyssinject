import { Controller, Get, Query } from '@nestjs/common';
import { DataSource } from 'typeorm';

@Controller('items')
export class ItemsController {
  constructor(private readonly dataSource: DataSource) {}

  @Get()
  find(@Query('sort') sort: string): Promise<unknown> {
    return this.dataSource.query(`SELECT * FROM items ORDER BY ${sort}`);
  }

  findSafe(id: number): Promise<unknown> {
    return this.dataSource.query('SELECT * FROM items WHERE id = $1', [id]);
  }
}
